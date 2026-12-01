"""Local proxy that adds Grafana's admin Basic auth header so a browser can open a dashboard for a screenshot
without the password being typed or printed (k3d-kubeheal only).

    python docs/kubeheal/demo/grafana_header_proxy.py [--listen 3100] [--target http://localhost:3000]

Needs the Grafana port-forward on localhost:3000 (kubectl --context k3d-kubeheal -n monitoring port-forward
svc/monitoring-grafana 3000:80). It reads the admin user and password from the Secret `kubeheal-grafana-admin` of the
monitoring namespace (created by demo/k3d/up.ps1; installs from before 2026-12-02 used the chart's `monitoring-grafana`)
inside this process, never prints them, and listens on 127.0.0.1 only. Stop it with Ctrl+C.
Read-only in effect: it forwards GET and HEAD, and POST only to /api/ds/query (the dashboard's data queries);
every other POST gets a 405."""
import argparse
import base64
import subprocess
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CTX = "k3d-kubeheal"
HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization", "content-length",
       "content-encoding", "host", "authorization"}


GRAFANA_SECRETS = ("kubeheal-grafana-admin", "monitoring-grafana")   # current name first, older installs second


def secret_value(key: str) -> str:
    for name in GRAFANA_SECRETS:
        out = subprocess.run(["kubectl", "--context", CTX, "-n", "monitoring", "get", "secret", name, "-o",
                              "jsonpath={.data.%s}" % key], capture_output=True, text=True, timeout=30).stdout.strip()
        if out:
            return base64.b64decode(out).decode()
    return ""


def make_handler(target: str, auth: str):
    class Handler(BaseHandler):
        pass
    Handler.target = target.rstrip("/")
    Handler.auth = auth
    return Handler


class BaseHandler(BaseHTTPRequestHandler):
    target = ""
    auth = ""

    def _forward(self, send_body: bool):
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        headers["Authorization"] = self.auth
        headers["Accept-Encoding"] = "identity"
        data = None
        if self.command == "POST":
            data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            headers["Content-Type"] = self.headers.get("Content-Type", "application/json")
        req = urllib.request.Request(self.target + self.path, data=data, headers=headers, method=self.command)
        try:
            resp = urllib.request.urlopen(req, timeout=60)
        except urllib.error.HTTPError as exc:
            resp = exc
        body = resp.read()
        self.send_response(resp.status if hasattr(resp, "status") else resp.code)
        for k, v in resp.headers.items():
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def do_GET(self):
        self._forward(True)

    def do_POST(self):
        if self.path.split("?")[0] != "/api/ds/query":
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._forward(True)

    def do_HEAD(self):
        self._forward(False)

    def log_message(self, *args):          # no request logging: nothing sensitive can leak into a log
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=3100)
    ap.add_argument("--target", default="http://localhost:3000")
    a = ap.parse_args()
    user, password = secret_value("admin-user"), secret_value("admin-password")
    if not user or not password:
        raise SystemExit("could not read the Grafana admin Secret (is the context k3d-kubeheal and the Secret present?)")
    auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    server = ThreadingHTTPServer(("127.0.0.1", a.listen), make_handler(a.target, auth))
    print(f"Grafana header proxy on http://127.0.0.1:{a.listen} -> {a.target} (credentials loaded, not shown)", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
