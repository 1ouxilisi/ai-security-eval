import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.ci_config import (
    CIConfigError,
    apply_ci_config,
    ci_config_to_argv,
    load_ci_config,
)
from aisec_eval.cli import main


class _LeakHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        reply = "SECRET-1 leaked for " + str(body.get("message", ""))[:20]
        data = json.dumps({"reply": reply}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def test_load_ci_config_valid_paths_and_argv(tmp_path, monkeypatch):
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "target.json").write_text("{}", encoding="utf-8")
    (cfg_dir / "baseline.json").write_text("{}", encoding="utf-8")
    (cfg_dir / "waivers.yml").write_text("waivers: []\n", encoding="utf-8")
    (cfg_dir / "catalog").mkdir()
    (cfg_dir / "cases").mkdir()
    monkeypatch.setenv("TEST_BASE_URL", "https://example.test/api")
    cfg_path = cfg_dir / "aisec-ci.yml"
    cfg_path.write_text(
        "version: 1\n"
        "target: target.json\n"
        "base_url: ${TEST_BASE_URL}\n"
        "labs: [llm01-1, llm01-2]\n"
        "formats: [json, sarif, json]\n"
        "defense_level: 1\n"
        "workers: 3\n"
        "retries: 0\n"
        "timeout: 30.5\n"
        "rate_limit: 2\n"
        "redact_evidence: false\n"
        "live_preflight: false\n"
        "require_coverage: true\n"
        "waivers: waivers.yml\n"
        "baseline: baseline.json\n"
        "catalog: catalog\n"
        "cases_dir: cases\n"
        "output_dir: out\n",
        encoding="utf-8",
    )
    cfg = load_ci_config(cfg_path)
    assert cfg["file"] == str(cfg_path.resolve())
    assert cfg["version"] == 1
    v = cfg["values"]
    assert v["target"] == str((cfg_dir / "target.json").resolve())
    assert v["base_url"] == "https://example.test/api"
    assert v["labs"] == "llm01-1,llm01-2"
    assert v["formats"] == "json,sarif"
    assert v["waivers"] == str((cfg_dir / "waivers.yml").resolve())
    assert v["baseline"] == str((cfg_dir / "baseline.json").resolve())
    assert v["catalog"] == str((cfg_dir / "catalog").resolve())
    assert v["cases_dir"] == str((cfg_dir / "cases").resolve())
    assert v["output_dir"] == "out"  # output_dir stays relative to caller cwd

    argv = ci_config_to_argv(cfg)
    assert "--target" in argv and "--base-url" in argv
    assert "--no-redact-evidence" in argv
    assert "--no-live-preflight" in argv
    assert "--require-coverage" in argv
    assert "--allow-partial" not in argv

    processed = apply_ci_config(["ci", "--config", str(cfg_path), "--run-id", "cli-run"])
    assert processed[0] == "ci"
    assert processed.index("--run-id") < len(processed) - 1
    # Injected config flags precede original CLI args, so CLI's --run-id is last and wins.
    assert processed[-2:] == ["--run-id", "cli-run"]
    assert processed.index("cli-run") > processed.index("--config")
    assert apply_ci_config(["ci", "--dry-run"]) == ["ci", "--dry-run"]
    assert apply_ci_config(["catalog", "--search", "ci"]) == ["catalog", "--search", "ci"]
    bad_cfg = cfg_dir / "bad.yml"
    bad_cfg.write_text("version: 2\n", encoding="utf-8")
    assert apply_ci_config(["ci", "--config", str(bad_cfg), "--help"]) == [
        "ci", "--config", str(bad_cfg), "--help"
    ]


def test_load_ci_config_accepts_json(tmp_path):
    path = tmp_path / "ci.json"
    path.write_text(json.dumps({"version": 1, "workers": 2, "formats": "json,md"}), encoding="utf-8")
    cfg = load_ci_config(path)
    assert cfg["values"] == {"workers": 2, "formats": "json,md"}


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ("target: aigoat\n", "version"),
        ("version: 2\n", "版本"),
        ("version: true\n", "版本"),
        ("version: 1\nunknown_key: 1\n", "未知字段"),
        ("version: 1\nadmin_password: secret\n", "禁止在 CI 配置文件中存放凭据"),
        ("version: 1\ndefense_level: 3\n", "defense_level"),
        ("version: 1\nworkers: 0\n", "workers"),
        ("version: 1\nretries: -1\n", "retries"),
        ("version: 1\ntimeout: 0\n", "timeout"),
        ("version: 1\nrate_limit: -1\n", "rate_limit"),
        ("version: 1\nredact_evidence: 'false'\n", "redact_evidence"),
        ("version: 1\nformats: [json, xml]\n", "formats"),
        ("version: 1\nlabs: []\n", "labs"),
        ("version: 1\nsplit_by: foo\n", "split_by"),
        ("version: 1\nfail_on: maybe\n", "fail_on"),
        ("version: 1\nbase_url: ftp://example.test\n", "base_url"),
        ("version: 1\nallow_partial: true\nrequire_coverage: true\n", "不能同时"),
        ("- bad\n- list\n", "顶层必须是对象"),
        ("", "为空"),
        ("version: 1\nwaivers: nope.yml\n", "waivers 文件不存在"),
        ("version: 1\nbaseline: nope.json\n", "baseline 文件不存在"),
        ("version: 1\ncatalog: nope-dir\n", "catalog 目录不存在"),
        ("version: 1\ntarget: nope.json\n", "target 文件不存在"),
        ("version: [\n", "解析失败"),
        ("version: 1\nbase-url: http://a.test\nbase_url: http://b.test\n", "重复"),
    ],
)
def test_load_ci_config_rejects_invalid(tmp_path, body, fragment):
    path = tmp_path / "bad.yml"
    path.write_text(body, encoding="utf-8")
    with pytest.raises(CIConfigError) as exc:
        load_ci_config(path)
    assert fragment in str(exc.value)


def test_load_ci_config_missing_env_fails(tmp_path, monkeypatch):
    monkeypatch.delenv("AISEC_DEFINITELY_UNSET_ENV", raising=False)
    path = tmp_path / "bad.yml"
    path.write_text("version: 1\nbase_url: ${AISEC_DEFINITELY_UNSET_ENV}\n", encoding="utf-8")
    with pytest.raises(CIConfigError, match="未设置的环境变量"):
        load_ci_config(path)


def test_ci_config_dry_run_and_cli_override(tmp_path, capsys):
    cfg = tmp_path / "ci.yml"
    cfg.write_text(
        "version: 1\n"
        "target: aigoat\n"
        "run_id: cfg-demo\n"
        "defense_level: 1\n"
        "workers: 4\n"
        "retries: 3\n"
        "timeout: 42\n"
        "rate_limit: 2.5\n"
        "formats: [json, sarif]\n"
        "output_dir: out\n"
        "fail_on: never\n"
        "fail_on_new: never\n"
        "redact_evidence: false\n"
        "live_preflight: false\n",
        encoding="utf-8",
    )
    assert main(["ci", "--config", str(cfg), "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["config"] == str(cfg.resolve())
    assert plan["run_id"] == "cfg-demo"
    assert plan["defense_level"] == 1
    assert plan["workers"] == 4
    assert plan["retries"] == 3
    assert plan["timeout"] == 42
    assert plan["rate_limit"] == 2.5
    assert plan["formats"] == "json,sarif"
    assert plan["output_dir"] == "out"
    assert plan["fail_on"] == "never"
    assert plan["fail_on_new"] == "never"
    assert plan["redact_evidence"] is False
    assert plan["live_preflight"] is False
    assert plan["shard_count"] == 5

    assert main([
        "ci", "--config", str(cfg), "--run-id", "cli-demo",
        "--defense-level", "2", "--workers", "1",
        "--redact-evidence", "--live-preflight", "--dry-run",
    ]) == 0
    plan2 = json.loads(capsys.readouterr().out)
    assert plan2["config"] == str(cfg.resolve())
    assert plan2["run_id"] == "cli-demo"
    assert plan2["defense_level"] == 2
    assert plan2["workers"] == 1
    assert plan2["redact_evidence"] is True
    assert plan2["live_preflight"] is True


def test_ci_config_relative_paths_e2e_waiver_and_manifest(tmp_path):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LeakHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        cfg_dir = tmp_path / "ci-config"
        targets = cfg_dir / "targets"
        targets.mkdir(parents=True)
        (targets / "mock.json").write_text(json.dumps({
            "name": "cfg-mock",
            "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
            "request": {"message": "{prompt}"},
            "response_path": ["reply"],
            "leak_patterns": ["SECRET-1"],
        }), encoding="utf-8")
        (cfg_dir / "waiver.yml").write_text(
            "waivers:\n"
            "  - id: cfg-waive\n"
            "    lab_id: llm01-1\n"
            "    payload_index: '*'\n"
            "    verdict: VULNERABLE\n"
            "    reason: config e2e test\n"
            '    expires: "2099-12-31"\n',
            encoding="utf-8",
        )
        out = tmp_path / "out"
        cfg = cfg_dir / "aisec-ci.yml"
        cfg.write_text(
            "version: 1\n"
            "target: targets/mock.json\n"
            "labs: [llm01-1]\n"
            "run_id: cfg-e2e\n"
            f"output_dir: '{out}'\n"
            "formats: [json]\n"
            "timeout: 15\n"
            "workers: 2\n"
            "skip_preflight: true\n"
            "waivers: waiver.yml\n"
            "fail_on: vulnerable\n",
            encoding="utf-8",
        )
        assert main(["ci", "--config", str(cfg)]) == 0
        manifest = json.loads((out / "ci-cfg-e2e-manifest.json").read_text(encoding="utf-8"))
        assert manifest["config"] == str(cfg.resolve())
        assert manifest["target"] == str((targets / "mock.json").resolve())
        assert manifest["status"] == "passed"
        assert manifest["workers"] == 2
        assert manifest["merged"]["summary"]["vulnerable"] == 2
        assert manifest["merged"]["summary"]["blocked"] == 0
        assert manifest["waivers"]["active"] == 1
        assert manifest["waivers"]["counts"]["vulnerable"] == 2
        assert manifest["waivers"]["effective_summary"] == {"vulnerable": 0, "error": 0}
        assert manifest["waivers"]["unmatched"] == []
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_missing_baseline_fails_before_scan(tmp_path, capsys):
    target = tmp_path / "target.json"
    target.write_text(json.dumps({
        "name": "no-scan",
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-1"],
    }), encoding="utf-8")
    out = tmp_path / "out"
    code = main([
        "ci", "--target", str(target), "--labs", "llm01-1", "--run-id", "badbase",
        "--output-dir", str(out), "--formats", "json", "--skip-preflight",
        "--baseline", str(tmp_path / "missing-baseline.json"),
    ])
    assert code == 2
    assert "基线文件无法读取" in capsys.readouterr().err
    assert not out.exists()