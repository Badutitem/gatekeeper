"""Live monitoring dashboard (BUILD-SPEC, monitor.py).

``python3 -m gatekeeper monitor``: stdlib ``http.server`` page,
auto-refresh every 2 s: run status, step stream (last 30 audit
lines), budget gauges, processed vs quarantined counts, STOP button
(POST creates the STOP file). No JS framework, no external assets.
The page only reads the audit trail and the state store — it never
invents a status.
"""

from __future__ import annotations

import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .audit import AuditTrail
from .state import StateStore


def render_dashboard(out_dir, audit_path) -> str:
    """Build the dashboard HTML from live state (pure function, so
    tests can check it without starting a server)."""
    store = StateStore(out_dir)
    trail = AuditTrail(audit_path)
    all_records = trail.read()
    records = all_records[-30:]
    stopped = store.is_stopped()
    counts: dict[str, int] = {}
    quarantined = 0
    for record in all_records:
        counts[record.get("event", "?")] = \
            counts.get(record.get("event", "?"), 0) + 1
        if (record.get("event") == "TOOL_OK"
                and record.get("tool") == "quarantine_item"):
            quarantined += 1
    rows = "".join(
        f"<tr><td>{r.get('step')}</td><td>{html.escape(str(r.get('ts', '')))}</td>"
        f"<td>{html.escape(str(r.get('event', '')))}</td>"
        f"<td>{html.escape(str(r.get('input_ref', '')))}</td></tr>"
        for r in records)
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Gatekeeper monitor</title>
<meta http-equiv="refresh" content="2"></head><body>
<h1>Gatekeeper — live monitor</h1>
<p>Status: <strong>{'STOPPED' if stopped else 'RUNNING'}</strong></p>
<p>Steps: {trail.step} &middot; TOOL_OK: {counts.get('TOOL_OK', 0)}
&middot; Quarantined: {quarantined}
&middot; Denied: {counts.get('TOOL_DENIED', 0)}
&middot; Escalated: {counts.get('TOOL_ESCALATED', 0)}</p>
<table border="1"><tr><th>step</th><th>ts</th><th>event</th><th>item</th></tr>
{rows}</table>
<form method="post" action="/stop"><button type="submit">STOP</button></form>
</body></html>"""


def make_handler(out_dir, audit_path):
    """Build a request handler bound to *out_dir* / *audit_path*."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep test output clean
            pass

        def do_GET(self):
            page = render_dashboard(out_dir, audit_path).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def do_POST(self):
            if self.path == "/stop":
                StateStore(out_dir).stop("dashboard STOP button")
                self.send_response(303)
                self.send_header("Location", "/")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

    return Handler


def serve(out_dir, audit_path, host="127.0.0.1", port=8000):
    """Serve the dashboard forever (blocking)."""
    server = ThreadingHTTPServer(
        (host, port), make_handler(out_dir, audit_path))
    print(f"Gatekeeper monitor at http://{host}:{port}/ "
          f"(out_dir={out_dir})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
