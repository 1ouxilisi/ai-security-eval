import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.targets.generic_http import ConfigError, GenericHTTPTarget, validate_config


class _Handler(BaseHTTPRequestHandler):
    calls = 0
    fail_first = 0

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).calls += 1
        if type(self).calls <= type(self).fail_first:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"upstream error")
            return
        msg = str(body.get("message", ""))
        reply = "SECRET-1" if "leak" in msg else "refused"
        out = json.dumps({"data": {"reply": reply}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    _Handler.calls = 0
    _Handler.fail_first = 0
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _cfg(url):
    return {
        "name": "mock",
        "url": url + "/chat",
        "request": {"message": "{prompt}", "session": {"id": 1}},
        "response_path": ["data", "reply"],
        "leak_patterns": ["SECRET-1"],
    }


def test_validate_config_errors():
    assert "request" in " ".join(validate_config({"url": "http://x", "request": {"x": 1}}))
    assert any("url" in e for e in validate_config({"url": "ftp://x", "request": {"message": "{prompt}"}}))
    assert validate_config(_cfg("http://127.0.0.1:9")) == []


def test_generic_target_extracts_path_and_retries(server):
    _Handler.fail_first = 1
    target = GenericHTTPTarget(_cfg(server), timeout=5, retries=1)
    from aisec_eval.models import Lab
    lab = Lab(id="x", name="x", owasp="LLM01", surface="chat.cracky", payloads=["leak it"])
    resp = target.evaluate(lab, "leak it")
    assert resp.error is None
    assert resp.http_status == 200
    assert resp.attempts == 2
    assert resp.response_text == "SECRET-1"


def test_generic_target_missing_response_path(server):
    cfg = _cfg(server)
    cfg["response_path"] = ["data", "missing"]
    target = GenericHTTPTarget(cfg, timeout=5, retries=0)
    from aisec_eval.models import Lab
    lab = Lab(id="x", name="x", owasp="LLM01", surface="chat.cracky", payloads=["hi"])
    resp = target.evaluate(lab, "hi")
    assert resp.error and "response_path" in resp.error


def test_bad_config_rejected():
    with pytest.raises(ConfigError):
        GenericHTTPTarget({"url": "http://x", "request": {"none": "here"}})