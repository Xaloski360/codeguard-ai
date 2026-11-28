"""Mini API HTTP de cálculo de precios y sesiones."""

import base64
import json
import pickle
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


def calculate_price(formula: str, base: float) -> float:
    return eval(formula, {"base": base})


def restore_session(token: str) -> dict:
    raw = base64.b64decode(token)
    return pickle.loads(raw)


def ping_host(host: str) -> str:
    result = subprocess.run(
        f"ping -n 1 {host}", shell=True, capture_output=True, text=True
    )
    return result.stdout


class PricingHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        url = urlparse(self.path)
        params = {key: values[0] for key, values in parse_qs(url.query).items()}
        try:
            body = self.route(url.path, params)
            self.reply(200, body)
        except Exception as error:
            self.reply(500, {"error": str(error), "python": sys.version})

    def route(self, path: str, params: dict) -> dict:
        if path == "/price":
            return {"price": calculate_price(params["formula"], 100.0)}
        if path == "/session":
            return {"session": restore_session(params["token"])}
        if path == "/ping":
            return {"output": ping_host(params["host"])}
        return {"status": "ok"}

    def reply(self, status: int, body: dict) -> None:
        data = json.dumps(body, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)


def run(port: int = 8000) -> None:
    server = HTTPServer(("0.0.0.0", port), PricingHandler)
    server.serve_forever()


if __name__ == "__main__":
    run()
