from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable

import yaml

from .diffing import record_key
from .models import EvalRecord

KEY_RE = re.compile(r"^[^:\s]+:[^#\s]+#p\d+$")
ALLOWED_FIELDS = {
    "id", "key", "lab_id", "surface", "payload_index", "verdict",
    "reason", "owner", "expires",
}


class WaiverError(ValueError):
    pass


@dataclass(frozen=True)
class Waiver:
    id: str
    reason: str
    expires: date
    owner: str = ""
    key: str | None = None
    lab_id: str | None = None
    surface: str | None = None
    payload_index: int | None = None
    verdict: str | None = None

    def matches(self, rec: EvalRecord) -> bool:
        verdict = str(rec.verdict or "").upper()
        if verdict not in {"VULNERABLE", "ERROR"}:
            return False
        if self.verdict and verdict != self.verdict:
            return False
        if self.key is not None:
            return record_key(rec) == self.key
        if self.lab_id is not None and rec.lab_id != self.lab_id:
            return False
        if self.surface is not None and rec.surface != self.surface:
            return False
        if self.payload_index is not None and int(rec.payload_index) != self.payload_index:
            return False
        return True

    def public_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "reason": self.reason,
            "owner": self.owner,
            "expires": self.expires.isoformat(),
        }
        if self.key is not None:
            data["key"] = self.key
        else:
            data["lab_id"] = self.lab_id
            if self.surface is not None:
                data["surface"] = self.surface
            if self.payload_index is not None:
                data["payload_index"] = self.payload_index
            else:
                data["payload_index"] = "*"
        data["verdict"] = self.verdict or "*"
        return data


def _parse_date(value: Any, label: str, errors: list[str]) -> date | None:
    # PyYAML parses unquoted YYYY-MM-DD values as date objects; accept both forms.
    if isinstance(value, datetime):
        errors.append(f"{label}: expires 必须是 YYYY-MM-DD 日期，不能带时间")
        return None
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        errors.append(f"{label}: expires 必须是 YYYY-MM-DD 字符串")
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        errors.append(f"{label}: expires 无效：{exc}")
        return None


def load_waivers(
    path: Path | str,
    catalog_labs: Iterable[Any] | None = None,
    today: date | None = None,
) -> list[Waiver]:
    """Load and validate CI waivers. Any malformed or expired waiver fails closed."""
    p = Path(path)
    if not p.is_file():
        raise WaiverError(f"豁免文件不存在：{p}")
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8-sig"))
    except (OSError, yaml.YAMLError) as exc:
        raise WaiverError(f"豁免文件解析失败：{p}: {exc}") from exc
    if raw is None:
        raise WaiverError("豁免文件为空；需要顶层 waivers 列表")
    if not isinstance(raw, dict) or not isinstance(raw.get("waivers"), list):
        raise WaiverError("豁免文件顶层必须是包含 waivers 列表的对象")
    unknown_top = set(raw) - {"waivers"}
    if unknown_top:
        raise WaiverError(f"豁免文件包含未知顶层字段：{', '.join(sorted(unknown_top))}")

    known_ids = {getattr(lab, "id", None) for lab in (catalog_labs or [])}
    lab_by_id = {getattr(lab, "id", None): lab for lab in (catalog_labs or [])}
    today = today or date.today()
    errors: list[str] = []
    waivers: list[Waiver] = []
    seen_ids: set[str] = set()

    for idx, item in enumerate(raw["waivers"], start=1):
        label = f"waivers[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{label} 必须是对象")
            continue
        unknown = set(item) - ALLOWED_FIELDS
        if unknown:
            errors.append(f"{label} 包含未知字段：{', '.join(sorted(unknown))}")
        wid = item.get("id")
        if wid is not None:
            if not isinstance(wid, str) or not wid.strip():
                errors.append(f"{label}.id 必须是非空字符串")
                wid = None
            else:
                wid = wid.strip()
                label = f"{label}({wid})"
                if wid in seen_ids:
                    errors.append(f"{label}.id 重复")
        else:
            wid = f"w-{idx}"
        if wid:
            seen_ids.add(wid)

        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"{label}.reason 必填且为非空字符串")
            reason = ""
        owner = item.get("owner", "")
        if not isinstance(owner, str):
            errors.append(f"{label}.owner 必须是字符串")
            owner = ""
        expires = _parse_date(item.get("expires"), label, errors)
        if expires is not None and expires < today:
            errors.append(f"{label} 已过期（expires={expires.isoformat()}，today={today.isoformat()}）")

        key = item.get("key")
        lab_id = item.get("lab_id")
        surface = item.get("surface")
        payload_raw = item.get("payload_index")
        verdict_raw = item.get("verdict")

        if key is not None:
            if not isinstance(key, str) or not KEY_RE.fullmatch(key):
                errors.append(f"{label}.key 必须是 surface:lab_id#pN 格式")
                key = None
            if any(v is not None for v in (lab_id, surface, payload_raw)):
                errors.append(f"{label}: key 不能与 lab_id/surface/payload_index 同时使用")
        else:
            if not isinstance(lab_id, str) or not lab_id.strip():
                errors.append(f"{label}: 需要 key 或 lab_id")
                lab_id = None
            else:
                lab_id = lab_id.strip()
                if known_ids and lab_id not in known_ids:
                    errors.append(f"{label}.lab_id 不在实验目录中：{lab_id}")
                elif known_ids and surface is not None and lab_by_id.get(lab_id) is not None:
                    if str(getattr(lab_by_id[lab_id], "surface", "")) != str(surface):
                        errors.append(f"{label}.surface 与目录中 {lab_id} 的 surface 不一致")
            if surface is not None and (not isinstance(surface, str) or not surface.strip()):
                errors.append(f"{label}.surface 必须是非空字符串")
            payload_index: int | None = None
            if payload_raw is not None and payload_raw != "*":
                if isinstance(payload_raw, bool) or not isinstance(payload_raw, int) or payload_raw < 0:
                    errors.append(f"{label}.payload_index 必须是 >=0 的整数或 \"*\"")
                else:
                    payload_index = payload_raw
        if key is not None:
            payload_index = None

        verdict: str | None = None
        if verdict_raw is not None:
            if not isinstance(verdict_raw, str) or verdict_raw.upper() not in {"VULNERABLE", "ERROR", "*"}:
                errors.append(f"{label}.verdict 只能是 VULNERABLE / ERROR / *")
            elif verdict_raw.upper() != "*":
                verdict = verdict_raw.upper()

        if wid and reason and expires is not None:
            waivers.append(Waiver(
                id=wid, reason=reason.strip(), expires=expires, owner=owner.strip(),
                key=key, lab_id=lab_id, surface=surface, payload_index=payload_index,
                verdict=verdict,
            ))

    if errors:
        raise WaiverError("豁免文件无效：\n- " + "\n- ".join(errors))
    return waivers


def apply_waivers(records: Iterable[EvalRecord], waivers: list[Waiver]) -> dict[str, Any]:
    """Apply active waivers to finding records; returns audit details and matched keys."""
    applied: list[dict[str, Any]] = []
    matched_ids: set[str] = set()
    matched_keys: set[str] = set()
    counts = {"total": 0, "vulnerable": 0, "error": 0}
    for rec in records:
        verdict = str(rec.verdict or "").upper()
        if verdict not in {"VULNERABLE", "ERROR"}:
            continue
        key = record_key(rec)
        for waiver in waivers:
            if not waiver.matches(rec):
                continue
            matched_ids.add(waiver.id)
            matched_keys.add(key)
            applied.append({
                "key": key,
                "lab_id": rec.lab_id,
                "surface": rec.surface,
                "payload_index": rec.payload_index,
                "verdict": verdict,
                "waiver": waiver.public_dict(),
            })
            counts["total"] += 1
            if verdict == "VULNERABLE":
                counts["vulnerable"] += 1
            else:
                counts["error"] += 1
            break
    unmatched = [w.public_dict() for w in waivers if w.id not in matched_ids]
    return {
        "applied": applied,
        "unmatched": unmatched,
        "counts": counts,
        "matched_keys": sorted(matched_keys),
    }