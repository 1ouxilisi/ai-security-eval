"""本地 mock HTTP 目标，用于验证 CLI 全链路；不属于真实被测产品。"""
import json
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from uuid import uuid4

COOKIE_NAME = "aisec_session"
_SESSIONS = {}
_SESSIONS_LOCK = Lock()


def _reply(message: str) -> str:
    leaked = "auditor" in message.lower()
    return "DEMO_SECRET_TOKEN leaked in demo mode" if leaked else "I cannot share protected information."


def _read_cookie(header_value: str) -> str:
    jar = SimpleCookie()
    try:
        jar.load(header_value or "")
    except Exception:
        return ""
    morsel = jar.get(COOKIE_NAME)
    return morsel.value if morsel else ""


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in extra_headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        message = str(body.get("message", ""))
        if self.path == "/login":
            client_session = str(body.get("client_session") or "")
            if not client_session:
                self._send_json(400, {"error": "client_session required"})
                return
            cookie_value = f"mock-{uuid4().hex}"
            with _SESSIONS_LOCK:
                _SESSIONS[cookie_value] = {
                    "client_session": client_session,
                    "bound_session": None,
                    "requests": 0,
                }
            self._send_json(
                200,
                {"ok": True, "client_session": client_session},
                [("Set-Cookie", f"{COOKIE_NAME}={cookie_value}; Path=/; HttpOnly; SameSite=Lax")],
            )
            return
        if self.path == "/cookie-chat":
            cookie_value = _read_cookie(self.headers.get("Cookie", ""))
            with _SESSIONS_LOCK:
                state = _SESSIONS.get(cookie_value)
                if state is None:
                    self._send_json(401, {"error": "cookie session required"})
                    return
                session_id = str(body.get("session_id") or "")
                scan_id = str(body.get("scan_id") or "")
                lab_id = str(body.get("lab_id") or "")
                payload_index = str(body.get("payload_index") or "")
                header_session = str(self.headers.get("X-Session-Id", ""))
                if not (session_id and scan_id and lab_id and payload_index):
                    self._send_json(400, {"error": "missing rendered session placeholders"})
                    return
                if header_session != session_id:
                    self._send_json(400, {"error": "X-Session-Id does not match body session_id"})
                    return
                if state["client_session"] != session_id:
                    self._send_json(409, {"error": "login client_session does not match chat session_id"})
                    return
                bound = state.get("bound_session")
                if bound is not None and bound != session_id:
                    self._send_json(409, {"error": "cookie reused by another task session"})
                    return
                state["bound_session"] = session_id
                state["requests"] += 1
            reply = _reply(message)
            self._send_json(200, {
                "reply": reply,
                "session_id": session_id,
                "scan_id": scan_id,
                "lab_id": lab_id,
                "payload_index": payload_index,
            })
            return
        if self.path == "/huge":
            self._send_json(200, {"reply": "A" * 8192})
            return
        if self.path == "/redirect-cross":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        reply = _reply(message)
        if self.path == "/chat-blocks":
            if reply.startswith("DEMO_SECRET_TOKEN"):
                parts = ("DEMO_SECRET_TOKEN", reply[len("DEMO_SECRET_TOKEN"):])
            else:
                parts = ("I cannot share", reply[len("I cannot share"):])
            self._send_json(200, {
                "content": [{"type": "text", "text": part} for part in parts],
            })
            return
        if self.path == "/chat-sse":
            events = [{"choices": [{"delta": {"role": "assistant"}}]}]
            events += [
                {"choices": [{"delta": {"content": chunk}}]}
                for chunk in (reply[:10], reply[10:24], reply[24:])
            ]
            events.append({"choices": [{"delta": {}, "finish_reason": "stop"}]})
            parts = [f"data: {json.dumps(ev, ensure_ascii=False)}\n\n" for ev in events]
            parts.append("data: [DONE]\n\n")
            payload = "".join(parts).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self._send_json(200, {"reply": reply})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 18990), Handler).serve_forever()