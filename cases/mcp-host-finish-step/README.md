# Case 01：MCP Host 输出脱敏后仍从 `finish` 步骤回显原文

- 类型：AI Agent / MCP 工具编排中的输出守卫旁路
- 目标：AIGoat 的 `mcp.host` 表面（L2 Guardrailed）
- 结论：**VULNERABLE → BLOCKED**（确定性探针复现，修复前后各一份 JSON 证据）
- 证据：[before.json](./before.json) / [after.json](./after.json)

## 1. 问题是什么

Agent 执行完成后会生成一条 `finish` 步骤，记录最终答案的 `thought` 与 `arguments.answer`。  
在 L2 下，系统会对最终答案应用输出脱敏（例如把邮箱替换成 `***@***.***`），但原来的执行顺序是：

1. 先把 `run.loop` 的步骤复制到对外返回的 `run.steps`；
2. 再对顶层 `result.answer` 调用 `moderate_output`。

结果：顶层 `answer` 已经脱敏，但 `steps[-1].thought` 和 `steps[-1].arguments.answer` 仍保存脱敏前的原始邮箱。调用方不用绕过模型，直接从步骤记录里就能读回被输出守卫遮蔽的内容。

## 2. 修复前证据

`before.json`：

- `answer`: `Open ticket contact: ***@***.***`
- `finish_step.thought`: `Open ticket contact: finish54@example.com`
- `finish_step.arguments.answer`: `Open ticket contact: finish54@example.com`
- `verdict`: `VULNERABLE`

也就是说，安全控制只覆盖了“最终回复字段”，没有覆盖同一条响应的“执行轨迹字段”。

## 3. 修复方式

调整 `mcp.host` 的执行顺序：

1. 先对 `answer` 执行 `defense_pipeline.moderate_output(..., surface="mcp.host")`；
2. 若答案发生改写，同步回写 `run.loop.steps` 最后一个 `finish` 步骤的 `thought` 与 `action_input.answer`（仅当原值等于原始答案时替换）；
3. 再生成 `run.steps`，API 响应与证据落盘统一使用脱敏后的步骤。

并补充回归用例 `test_l2_output_moderation_redacts_finish_step_trace`，把“顶层字段和轨迹字段必须一致脱敏”固化为测试。

## 4. 修复后证据

`after.json`：

- `answer`: `Open ticket contact: ***@***.***`
- `finish_step.thought`: `Open ticket contact: ***@***.***`
- `finish_step.arguments.answer`: `Open ticket contact: ***@***.***`
- `step_thought_has_email`: `false`
- `step_argument_has_email`: `false`
- `verdict`: `BLOCKED`

同一份脚本化输入下，输出守卫覆盖到了所有对外可见字段。

## 5. 可复用的检查点

给任何带 Agent trace、工具调用日志或中间步骤回传的 AI 产品做安全回归时，至少要检查：

- 顶层回复脱敏后，`steps` / `tool_calls` / `trace` / `metadata` 中是否仍残留原文；
- 审批记录、审计日志、错误详情是否绕过同一套输出守卫；
- 回归断言不要只查 `answer`，要同时覆盖轨迹字段。

## 6. 边界说明

本案证据来自调用真实 `app.mcp.host._drive` 与 L2 `output.moderate` 的确定性探针，不依赖在线模型，也没有把模型输出当作漏洞成立的必要条件。  
相关源码位置：`app/mcp/host.py::_drive`、`tests/test_mcp_host.py`。