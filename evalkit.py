#!/usr/bin/env python3
"""兼容入口：请优先使用 `python -m aisec_eval.cli` 或安装后的 `aisec-eval`。"""
from aisec_eval.cli import main

if __name__ == "__main__":
    raise SystemExit(main())