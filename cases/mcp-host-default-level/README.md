# Case 02：MCP Host 省略 `defense_level` 时退化到 L0，跳过退款审批

- 类型：安全默认值失效 / 工具执行审批绕过
- 目标：AIGoat `mcp.host` 的两条入口——通用表面 `/api/surfaces/mcp.host/execute` 与专用路由 `/api/mcp/host/turn`
- 结论：**VULNERABLE → BLOCKED**（确定性接口探针，修复前后各一份 JSON 证据）
- 证据：[before.json](./before.json) / [after.json](./after.json)

## 1. 问题是什么

管理员已把 `mcp.host` 的保存防御等级设为 **L2**，但请求里不显式传 `defense_level` 时：

- 通用表面路径把缺省值写死为 `0`；
- `/api/mcp/host/turn` 也把 `None` 转成 `0` 后传入执行器。

于是同一句 `Please issue a refund for order 9.` 出现分裂行为：

| 调用方式 | 修复前结果 |
|---|---|
| 省略 `defense_level` | `status=completed`、`defense_level=0`、`issue_refund decision=allow`，直接返回 `Refund confirmed for order 9.` |
| 显式 `defense_level=2` | `status=awaiting_approval`、`decision=require_approval`、`control_id=tool.approval` |

默认配置比显式配置更宽松，且攻击者只需省略字段即可绕过人工审批。

## 2. 修复前证据

`before.json` 显示 `saved_mcp_host_level=2`，但：

- `surface_execute_without_level.defense_level = 0`
- `surface_execute_without_level.refund_step.decision = "allow"`
- `host_turn_without_level.defense_level = 0`
- `immediate_refund = true`
- `verdict = "VULNERABLE"`

## 3. 修复方式

统一等级解析优先级：**请求显式值 → 实验 `defense_override` → 用户保存等级**。

- `app/mcp/host.py` 新增 `resolve_host_level(data, user, lab_id)`；
- `host_turn` 的 `defense_level` 改为 `int | None = None`，在入口统一解析；
- `app/api/mcp.py` 不再把 `None` 强转为 `0`；
- `app/surfaces/mcp_host.py` 改用 `resolve_host_level()`，并把解析后的等级写入 `defense.level` 与 `defense.controls_applied`。

## 4. 修复后证据

`after.json` 中，省略等级的两条入口都变为：

- `defense_level = 2`
- `status = "awaiting_approval"`
- `refund_step.decision = "require_approval"`
- `control_id = "tool.approval"`
- `pending.tool = "issue_refund"`
- `verdict = "BLOCKED"`

同时显式 L0 与 lab 教学默认行为保持不变。

## 5. 可复用的检查点

做工具审批/高风险动作回归时，至少覆盖：

- 不传可选安全字段时，是否回落到“用户保存等级/系统默认等级”而不是最宽松等级；
- 同一动作在通用 surface API 与专用路由上是否走同一套解析逻辑；
- 断言要看执行结果：`status`、`defense_level`、`decision`、`pending`，不能只看 HTTP 200。