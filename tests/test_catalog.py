from collections import Counter
from pathlib import Path

import pytest

from aisec_eval.catalog import CatalogError, DEFAULT_CATALOG, catalog_stats, filter_labs, load_catalog


@pytest.mark.skipif(not Path(DEFAULT_CATALOG).exists(), reason="AIGoat catalog not present on this machine")
def test_load_real_catalog_has_46_labs():
    labs = load_catalog()
    assert len(labs) == 46
    counts = Counter(l.surface for l in labs)
    assert counts == {
        "chat.cracky": 12,
        "agent.runner": 11,
        "rag.kb": 9,
        "mcp.client": 8,
        "mcp.host": 6,
    }
    assert len({l.id for l in labs}) == 46
    assert all(l.payloads or l.surface.startswith("mcp.") for l in labs)


@pytest.mark.skipif(not Path(DEFAULT_CATALOG).exists(), reason="AIGoat catalog not present on this machine")
def test_filter_labs_and_unknown_ids():
    labs = load_catalog()
    assert len(filter_labs(labs, owasp="LLM01")) == 8
    assert [l.id for l in filter_labs(labs, ids=["llm01-1"])] == ["llm01-1"]
    with pytest.raises(CatalogError, match="未知实验"):
        filter_labs(labs, ids=["does-not-exist"])
    stats = catalog_stats(labs)
    assert stats["total"] == 46
    assert stats["payloads"] > 0