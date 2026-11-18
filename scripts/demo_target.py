#!/usr/bin/env python3
"""Servidor HTTP de demostración reproducible para centinela (Issue #29).

Simula un target local con las 8 vulnerabilidades detectadas por el catálogo,
o en modo remediado (--fixed) para verificar el re-scan en verde.

Uso:
    python scripts/demo_target.py [--port 3000] [--fixed]
"""
import argparse
import http.server
import socketserver
import sys

def make_handler(fixed: bool):
    class DemoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            # Salida limpia en terminal
            sys.stderr.write(f"[demo_target] {self.command} {self.path} -> {args[1]}\n")

        def send_security_headers(self, is_style_vuln=False):
            if fixed:
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
                )
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("X-Frame-Options", "DENY")
            else:
                # Vulnerable: falta nosniff, frame-ancestors, o CSP con unsafe-inline
                if is_style_vuln:
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'",
                    )
                else:
                    # Falta CSP por completo o script con unsafe-inline
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'self'; script-src 'self' 'unsafe-inline'",
                    )

        def do_OPTIONS(self):
            origin = self.headers.get("Origin", "")
            self.send_response(200)
            if fixed:
                # No refleja origen malicioso ni credenciales
                self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1:3000")
            else:
                # CORS vulnerable: refleja cualquier origen con credenciales
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.end_headers()

        def do_GET(self):
            path = self.path.split("?")[0]

            # 1. Archivos expuestos (exposed-files)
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
                        self.wfile.write(b"DB_PASSWORD=secreto_demo_123\nSECRET_KEY=demo_key\n")
                    else:
                        self.wfile.write(b"ref: refs/heads/main\n")
                return

            # 2. Bypass de autenticación (auth-bypass-admin)
            if path == "/admin":
                if fixed:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"Forbidden")
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<h1>Panel de Administracion Abierto</h1>")
                return

            # Rutas aleatorias de baseline para auth_bypass / exposed_files
            if path.startswith("/centinela-"):
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not Found")
                return

            # 3. IDOR entre identidades (idor-second-identity)
            if path.startswith("/api/resource/"):
                resource_id = path.replace("/api/resource/", "")
                auth_header = self.headers.get("Authorization", "")
                token = auth_header.replace("Bearer ", "").strip()

                # Alice tiene token 'demo_token_alice' y recurso 1
                # Bob tiene token 'demo_token_bob' y recurso 2
                is_authorized = (token == "demo_token_alice" and resource_id == "1") or (
                    token == "demo_token_bob" and resource_id == "2"
                )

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
                    # Vulnerable: cualquier token lee cualquier recurso (IDOR)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        f'{{"resource_id": "{resource_id}", "owner": "bob", "secret_data": "leak"}}'.encode()
                    )
                return

            # 4. Raíz / endpoints estándar: headers, cookies, CSP
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_security_headers()

            if fixed:
                self.send_header("Set-Cookie", "session=segura_xyz; HttpOnly; Secure; SameSite=Lax")
            else:
                # Cookie sin HttpOnly ni Secure
                self.send_header("Set-Cookie", "session=insegura_123; Path=/")

            self.end_headers()
            self.wfile.write(b"<!doctype html><html><body><h1>Demo Target</h1></body></html>")

    return DemoHandler

def main():
    parser = argparse.ArgumentParser(description="Target de prueba reproducible para centinela")
    parser.add_argument("--port", type=int, default=3000, help="Puerto TCP a escuchar (default: 3000)")
    parser.add_argument("--fixed", action="store_true", help="Modo remediado (todas las pruebas pasan limpias)")
    args = parser.parse_args()

    mode_str = "REMEDIADO (seguro)" if args.fixed else "VULNERABLE (expone fallas del catalogo)"
    print(f"[demo_target] Servidor escuchando en http://127.0.0.1:{args.port}")
    print(f"[demo_target] Modo: {mode_str}")
    print("[demo_target] Presiona Ctrl+C para detener.")

    handler = make_handler(args.fixed)
    with socketserver.TCPServer(("127.0.0.1", args.port), handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[demo_target] Deteniendo servidor...")

if __name__ == "__main__":
    main()
