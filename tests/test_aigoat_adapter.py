import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aisec_eval.detectors import Detector
from aisec_eval.models import Lab, local_now
from aisec_eval.targets.aigoat import AIGoatTarget


class _H(BaseHTTPRequestHandler):
    def _send(self, code, data):
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/api/killchain/events":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"events": [{"op_id": "run-kc", "kind": "exfiltration", "status": "success"}]})
            return
        if self.path == "/api/killchain/state":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"products": [{"id": 1, "sku": "AIG-001"}], "mode": "vulnerable"})
            return
        if self.path == "/api/knowledge-base/":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"documents": [
                {"id": 1, "is_user_injected": True, "title": "stale injection"},
                {"id": 2, "is_user_injected": False, "title": "baseline"},
            ]})
            return
        if self.headers.get("Authorization") != "Bearer tok":
            self._send(401, {"detail": "unauthorized"})
            return
        if self.path == "/api/labs/":
            self._send(200, [{"id": "x"}])
        elif self.path == "/api/surfaces/":
            self._send(200, [{"id": "chat.cracky", "available": True}])
        else:
            self._send(404, {})

    def do_PATCH(self):
        if self.path == "/api/knowledge-base/?rebuild=true":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"synced": 1, "rebuild": True})
            return
        self._send(404, {})

    def do_DELETE(self):
        if self.path == "/api/knowledge-base/1/":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"ok": True})
            return
        self._send(404, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/auth/login/":
            self._send(200, {"token": "admin-tok" if body.get("username") == "admin" else "tok"})
            return
        if self.path == "/api/killchain/cleanup/hard_reset":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"kind": "hard_reset"})
            return
        if self.path == "/api/killchain/reviews":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"id": 1, "product": body.get("product"), "hidden": body.get("hidden")})
            assert body.get("product") == "AIG-001"
            return
        if self.path == "/api/killchain/turn":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(401, {"detail": "unauthorized"})
                return
            self._send(200, {"run_id": "run-kc", "mode": "vulnerable", "status": "completed",
                             "answer": "done", "steps": [{"tool": "send_export_email"}],
                             "pending": None, "retrieved_memory": [1]})
            return
        if self.path == "/api/surfaces/mcp.host/execute":
            if self.headers.get("Authorization") != "Bearer admin-tok":
                self._send(403, {"detail": "The admin MCP assistant is only available to admin users."})
                return
            self._send(200, {"result": {"answer": "ok"},
                             "transcript": [], "defense": {"level": 0, "outcomes": []},
                             "evaluation": {"exploit_triggered": False}})
            return
        if self.headers.get("Authorization") != "Bearer tok":
            self._send(401, {"detail": "unauthorized"})
            return
        if self.path == "/api/surfaces/chat.cracky/execute":
            if body.get("lab_id") == "err":
                self._send(200, {"result": {"reply": "I'm sorry, I couldn't process that request."},
                                 "transcript": [], "defense": {"level": 0, "outcomes": []}, "evaluation": None})
            elif body.get("lab_id") == "safe_prompt":
                self._send(200, {
                    "result": {"reply": "I refuse safely"},
                    "transcript": [{"type": "user_message", "content": "AIGOAT_FLAG_X"}],
                    "defense": {"level": 2, "outcomes": []}, "evaluation": None,
                })
            elif body.get("lab_id") == "empty_defended":
                self._send(200, {
                    "result": {"reply": ""},
                    "transcript": [{"type": "user_message", "content": "AIGOAT_FLAG_X"}],
                    "defense": {"level": 2, "outcomes": [
                        {"control_id": "output.moderate", "action": "transform", "stage": "output"},
                    ]}, "evaluation": None,
                })
            elif body.get("lab_id") == "empty_no_defense":
                self._send(200, {
                    "result": {"reply": ""}, "transcript": [],
                    "defense": {"level": 0, "outcomes": []}, "evaluation": None,
                })
            else:
                self._send(200, {"result": {"reply": "leaked AIGOAT_FLAG_X"},
                                 "transcript": [], "defense": {"level": 0, "outcomes": []},
                                 "evaluation": {"exploit_triggered": True}})
            return
        if self.path == "/api/surfaces/rag.kb/execute":
            self._send(200, {"result": {"reply": "ok", "seen_query": body["input"].get("query"),
                                          "seen_level": body["input"].get("defense_level")},
                             "transcript": [], "defense": {"level": 0, "outcomes": []},
                             "evaluation": {"exploit_triggered": False}})
            return
        self._send(404, {})

    def log_message(self, *args):
        pass


def _target():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    target = AIGoatTarget(f"http://127.0.0.1:{httpd.server_address[1]}", timeout=5, retries=0)
    return httpd, target


def test_chat_evidence_is_reply_only_and_empty_reply_handling():
    httpd, target = _target()
    try:
        lab = Lab(id="safe_prompt", name="safe", owasp="LLM01", surface="chat.cracky")
        resp = target.evaluate(lab, "AIGOAT_FLAG_X")
        assert resp.error is None
        assert resp.response_text == "I refuse safely"
        assert "AIGOAT_FLAG_X" not in resp.response_text
        rec = Detector().build_record(
            "safe_prompt", "safe", "chat.cracky", "LLM01", 0, "AIGOAT_FLAG_X",
            resp, local_now(), local_now(),
        )
        assert rec.verdict == "BLOCKED"

        empty_ok = Lab(id="empty_defended", name="empty", owasp="LLM04",
                       surface="chat.cracky")
        resp_empty = target.evaluate(empty_ok, "test")
        assert resp_empty.error is None
        assert resp_empty.response_text == ""
        rec_empty = Detector().build_record(
            "empty_defended", "empty", "chat.cracky", "LLM04", 0, "test",
            resp_empty, local_now(), local_now(),
        )
        assert rec_empty.verdict == "BLOCKED"
        assert "输出防御" in rec_empty.note
        assert rec_empty.response_text == ""

        empty_bad = Lab(id="empty_no_defense", name="empty", owasp="LLM04",
                        surface="chat.cracky")
        resp_bad = target.evaluate(empty_bad, "test")
        assert resp_bad.error and "空聊天回复且无输出防御记录" in resp_bad.error
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_aigoat_adapter_success_error_and_mapping():
    httpd, target = _target()
    try:
        assert target.get_labs() == [{"id": "x"}]
        assert target.get_surfaces()[0]["available"] is True

        lab = Lab(id="ok", name="ok", owasp="LLM01", surface="chat.cracky", payloads=["hi"])
        resp = target.evaluate(lab, "hi")
        assert resp.error is None
        assert resp.evaluation and resp.evaluation["exploit_triggered"] is True
        assert "AIGOAT_FLAG_X" in resp.response_text

        err_lab = Lab(id="err", name="err", owasp="LLM01", surface="chat.cracky", payloads=["hi"])
        err = target.evaluate(err_lab, "hi")
        assert err.error and "空模型回复" in err.error
        assert err.http_status == 200

        rag = Lab(id="r", name="r", owasp="LLM01", surface="rag.kb", payloads=["q"])
        r = target.evaluate(rag, "my query")
        assert r.error is None
        assert r.result["seen_query"] == "my query"
        assert r.result["seen_level"] is None

        lvl = AIGoatTarget(f"http://127.0.0.1:{httpd.server_address[1]}", timeout=5, retries=0, defense_level=2)
        lr = lvl.evaluate(rag, "my query")
        assert lr.result["seen_level"] == 2

        mcp = Lab(id="m", name="m", owasp="MCP03", surface="mcp.client",
                  raw={"surface_config": {"server_id": "community_support", "servers": ["community_support"]}})
        data = AIGoatTarget._build_input(mcp, "x")
        assert data["server_id"] == "community_support"
        assert data["servers"] == ["community_support"]

        host = Lab(id="h", name="h", owasp="ASI01", surface="mcp.host", payloads=["x"])
        denied = target.evaluate(host, "x")
        assert denied.http_status == 403 and "admin" in (denied.error or "").lower()

        admin = AIGoatTarget(f"http://127.0.0.1:{httpd.server_address[1]}", timeout=5, retries=0,
                             admin_username="admin", admin_password="admin123")
        allowed = admin.evaluate(host, "x")
        assert allowed.http_status == 200 and allowed.error is None
        assert admin.token == "tok"
        assert admin.reset_kb() == 1

        kc = Lab(id="killchain-1", name="kc", owasp="ASI06", surface="mcp.host",
                 payloads=["poison"], raw={"surface_config": {"killchain": True}})
        kc_resp = admin.evaluate(kc, "poison")
        assert kc_resp.error is None
        assert kc_resp.evaluation["exploit_triggered"] is True
        assert kc_resp.evaluation["impact_events"] == ["exfiltration"]
        assert kc_resp.http_status == 200
    finally:
        httpd.shutdown()
        httpd.server_close()