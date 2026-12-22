#!/usr/bin/env python3
"""Reproducible demo HTTP server for sentihelx.

Simulates a local target with the 12 vulnerabilities detected by the catalog,
or in fixed mode (--fixed) to verify a clean re-scan.

Usage:
    python scripts/demo_target.py [--port 3000] [--fixed]
"""
import argparse
import http.server
import sys
import urllib.parse

class DemoServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(fixed: bool):
    class DemoHandler(http.server.BaseHTTPRequestHandler):
        # No version number in `Server` (headers-security-basic would flag it in --fixed mode)
        server_version = "demo"
        sys_version = ""

        def log_message(self, fmt, *args):
            # Clean terminal output
            sys.stderr.write(f"[demo_target] {self.command} {self.path} -> {args[1]}\n")

        def send_security_headers(self):
            if fixed:
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
                )
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("X-Frame-Options", "DENY")
            else:
                # Vulnerable: CSP with 'unsafe-inline' in script-src and style-src; no nosniff,
                # Referrer-Policy or X-Frame-Options
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'",
                )

        def do_OPTIONS(self):
            origin = self.headers.get("Origin", "")
            self.send_response(200)
            if fixed:
                # Does not reflect a malicious origin or credentials
                self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1:3000")
            else:
                # Vulnerable CORS: reflects any origin with credentials
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            # What the server announces (methods-allow-dangerous reads Allow, never the CORS header above)
            if fixed:
                self.send_header("Allow", "GET, HEAD, OPTIONS")
            else:
                self.send_header("Allow", "GET, TRACE, PUT")
            self.end_headers()

        def do_TRACE(self):
            # methods-trace-enabled: the vulnerable mode echoes the request like a server with TraceEnable on
            if fixed:
                self.send_response(405)
                self.send_header("Allow", "GET, HEAD, OPTIONS")
                self.end_headers()
                self.wfile.write(b"Method Not Allowed")
            else:
                echo = f"{self.command} {self.path} {self.request_version}\r\n{self.headers}".encode()
                self.send_response(200)
                self.send_header("Content-Type", "message/http")
                self.end_headers()
                self.wfile.write(echo)

        def do_GET(self):
            path = self.path.split("?")[0]

            # 1. Exposed files (exposed-files)
            if path in ("/.env", "/.git/HEAD"):
                if fixed:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b"Not Found")
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    if path == "/.env":
                        self.wfile.write(b"DB_PASSWORD=demo_secret_123\nSECRET_KEY=demo_key\n")
                    else:
                        self.wfile.write(b"ref: refs/heads/main\n")
                return

            # 2. Authentication bypass (auth-bypass-admin)
            if path == "/admin":
                if fixed:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"Forbidden")
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<h1>Open Admin Panel</h1>")
                return

            # 3. IDOR between identities (idor-second-identity)
            if path.startswith("/api/resource/"):
                resource_id = path.replace("/api/resource/", "")
                auth_header = self.headers.get("Authorization", "")
                token = auth_header.replace("Bearer ", "").strip()

                # Alice has token 'demo_token_alice' and resource 1
                # Bob has token 'demo_token_bob' and resource 2
                is_authorized = (token == "demo_token_alice" and resource_id == "1") or (
                    token == "demo_token_bob" and resource_id == "2"
                )

                if token not in ("demo_token_alice", "demo_token_bob"):
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error": "Unauthorized"}')
                    return

                if fixed:
                    if is_authorized:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(f'{{"resource_id": "{resource_id}", "data": "ok"}}'.encode())
                    else:
                        self.send_response(403)
                        self.end_headers()
                        self.wfile.write(b'{"error": "Forbidden"}')
                else:
                    # Vulnerable: any signed-in user reads any resource (IDOR)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        f'{{"resource_id": "{resource_id}", "owner": "bob", "secret_data": "leak"}}'.encode()
                    )
                return

            # 4. Open redirect (open-redirect-param). /login sends the visitor to next, redirect or return_to;
            # --fixed only to local paths. /bounce redirects locally and only repeats the value in its query,
            # which a check that looks for the host anywhere in Location would take for a finding.
            if path in ("/login", "/bounce"):
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                dest = next((query[k][0] for k in ("next", "redirect", "return_to") if k in query), "/")
                if path == "/bounce":
                    dest = "/landing?from=" + dest
                elif fixed and not (dest.startswith("/") and not dest.startswith("//") and "\\" not in dest):
                    dest = "/"
                self.send_response(302)
                self.send_header("Location", dest)
                self.end_headers()
                return

            # 5. Root: headers, cookies, CSP. Any other path (random baselines,
            # exposed-files probes) falls to the default 404.
            if path != "/":
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not Found")
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_security_headers()

            if fixed:
                self.send_header("Set-Cookie", "session=safe_xyz; HttpOnly; Secure; SameSite=Lax")
                # No SameSite on a harmless cookie is information, not a finding (cookies-samesite)
                self.send_header("Set-Cookie", "theme=dark; HttpOnly; Secure")
            else:
                # Cookie without HttpOnly or Secure, and SameSite=None without Secure (cookies-samesite)
                self.send_header("Set-Cookie", "session=unsafe_123; Path=/; SameSite=None")

            self.end_headers()
            self.wfile.write(b"<!doctype html><html><body><h1>Demo Target</h1></body></html>")

    return DemoHandler

def main():
    parser = argparse.ArgumentParser(description="Reproducible demo target for sentihelx")
    parser.add_argument("--port", type=int, default=3000, help="TCP port to listen on (default: 3000)")
    parser.add_argument("--fixed", action="store_true", help="Fixed mode (all checks pass clean)")
    args = parser.parse_args()

    mode_str = "FIXED (secure)" if args.fixed else "VULNERABLE (exposes the catalog's flaws)"
    print(f"[demo_target] Server listening on http://127.0.0.1:{args.port}")
    print(f"[demo_target] Mode: {mode_str}")
    print("[demo_target] Press Ctrl+C to stop.")

    handler = make_handler(args.fixed)
    with DemoServer(("127.0.0.1", args.port), handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[demo_target] Stopping server...")

if __name__ == "__main__":
    main()
