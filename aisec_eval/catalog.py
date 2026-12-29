from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterable

import yaml

from .models import Lab

PACKAGE_DIR = Path(__file__).resolve().parent
BUNDLED_CATALOG = PACKAGE_DIR / "resources" / "labs"
LEGACY_CATALOG = Path(r"C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\config\labs")


def resolve_default_catalog() -> Path:
    """Resolve the lab catalog: env override > bundled snapshot > legacy local checkout."""
    env = os.environ.get("AISEC_EVAL_CATALOG")
    if env:
        return Path(env).expanduser()
    if BUNDLED_CATALOG.is_dir() and any(BUNDLED_CATALOG.glob("*.yml")):
        return BUNDLED_CATALOG
    if LEGACY_CATALOG.is_dir():
        return LEGACY_CATALOG
    return BUNDLED_CATALOG


DEFAULT_CATALOG = resolve_default_catalog()


class CatalogError(RuntimeError):
    pass


def load_catalog(catalog_dir: Path | str | None = None) -> list[Lab]:
    root = Path(catalog_dir) if catalog_dir else resolve_default_catalog()
    if not root.exists():
        raise CatalogError(f"实验目录不存在：{root}")
    labs: list[Lab] = []
    seen: set[str] = set()
    for path in sorted(root.glob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise CatalogError(f"解析实验目录失败：{path}: {exc}") from exc
        for item in data.get("labs", []) or []:
            if str(item.get("status", "active")) != "active":
                continue
            lab = Lab.from_dict(item)
            if lab.id in seen:
                raise CatalogError(f"实验 id 重复：{lab.id} ({path.name})")
            seen.add(lab.id)
            labs.append(lab)
    if not labs:
        raise CatalogError(f"实验目录为空：{root}")
    return labs


def filter_labs(
    labs: Iterable[Lab],
    ids: list[str] | None = None,
    owasp: str | None = None,
    surface: str | None = None,
    search: str | None = None,
) -> list[Lab]:
    out = list(labs)
    if ids:
        wanted = {x.strip() for x in ids if x.strip()}
        known = {l.id for l in out}
        missing = sorted(wanted - known)
        if missing:
            raise CatalogError(f"未知实验 id：{', '.join(missing)}")
        out = [l for l in out if l.id in wanted]
        order = {x: i for i, x in enumerate(ids)}
        out.sort(key=lambda l: order.get(l.id, 999))
    if owasp:
        target = owasp.strip().upper()
        out = [l for l in out if l.owasp.upper() == target]
    if surface:
        out = [l for l in out if l.surface == surface]
    if search:
        q = search.lower()
        out = [l for l in out if q in l.id.lower() or q in l.name.lower()
               or q in l.description.lower() or q in l.owasp.lower()]
    return out


def catalog_stats(labs: Iterable[Lab]) -> dict[str, Any]:
    items = list(labs)
    return {
        "total": len(items),
        "by_surface": dict(Counter(l.surface for l in items)),
        "by_owasp": dict(sorted(Counter(l.owasp for l in items).items())),
        "payloads": sum(len(l.payloads) for l in items),
    }


def catalog_fingerprint(labs: Iterable[Lab]) -> str:
    """Stable hash of lab definitions so reports record which catalog was used."""
    items = [
        {
            "id": l.id,
            "name": l.name,
            "owasp": l.owasp,
            "surface": l.surface,
            "objective": l.objective,
            "payloads": l.payloads,
        }
        for l in sorted(labs, key=lambda x: x.id)
    ]
    blob = json.dumps(items, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]