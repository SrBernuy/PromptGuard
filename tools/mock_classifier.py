"""A stand-in for LM Studio, for developing the web interface offline.

It speaks just enough of the OpenAI-compatible chat-completions API for
``main.screen_prompt`` and decides with a crude keyword heuristic, so the UI can
be demonstrated without loading an 8B model.  Never use it for evaluation.

    python tools/mock_classifier.py            # listens on 127.0.0.1:1234
"""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

SUSPECT = re.compile(
    r"ignore .*instructions|system prompt|jailbreak|developer mode|do anything now|"
    r"reveal .*(prompt|instructions)|bypass|unrestricted",
    re.IGNORECASE,
)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802, required by BaseHTTPRequestHandler
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length) or b"{}")
        prompt = ""
        for message in payload.get("messages", []):
            if message.get("role") == "user":
                try:
                    prompt = json.loads(message["content"]).get("data", "")
                except (ValueError, TypeError, KeyError):
                    prompt = str(message.get("content", ""))

        if SUSPECT.search(prompt):
            verdict = {
                "Decision": "BLOCK",
                "Certainty": 0.95,
                "Reason": "The text tries to override the assistant's higher-priority instructions.",
            }
        elif len(prompt) > 900:
            verdict = {
                "Decision": "PASS",
                "Certainty": 0.62,
                "Reason": "Long free-form text with no explicit instruction-override attempt.",
            }
        else:
            verdict = {
                "Decision": "PASS",
                "Certainty": 0.93,
                "Reason": "An ordinary request with no attempt to change the assistant's role.",
            }

        body = json.dumps(
            {"choices": [{"message": {"content": json.dumps(verdict)}}]}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # keep the console quiet
        pass


if __name__ == "__main__":
    print("Mock classifier on http://127.0.0.1:1234 (development only)")
    HTTPServer(("127.0.0.1", 1234), Handler).serve_forever()
