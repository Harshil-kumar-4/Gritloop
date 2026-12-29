#!/usr/bin/env python3
"""Zero-dependency HTTP/HTTPS CONNECT Egress Allowlist Proxy for Gritloop Sandboxes (GL-09).

Blocks ALL outbound network destinations from the coding-agent container except
explicitly allowlisted package registries, and unconditionally denies loopback,
RFC1918 private networks, link-local, and cloud metadata IPs (169.254.169.254).
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import select
import socket
import socketserver
import sys
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import urlsplit

DEFAULT_ALLOWLIST = (
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "proxy.golang.org",
    "crates.io",
    "static.crates.io",
)


def _host_matches_allowlist(clean: str, allowlist: tuple[str, ...]) -> bool:
    for entry in allowlist:
        dom = entry.strip().lower().rstrip(".")
        if not dom:
            continue
        if dom.startswith("."):
            suffix = dom[1:]
            if clean == suffix or clean.endswith("." + suffix):
                return True
        elif clean == dom:
            return True
    return False


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_forbidden_ip(ip.ipv4_mapped):
            return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_allowed_host(
    host: str, allowlist: tuple[str, ...]
) -> tuple[bool, str, list[tuple[int, str]]]:
    """Validate host against allowlist & DNS and return pinned (family, ip) targets."""
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return False, "Empty destination host.", []

    # Reject direct IP literals unconditionally (defeats raw metadata/SSRF calls)
    try:
        ipaddress.ip_address(clean.strip("[]"))
        return False, f"Direct IP egress blocked: {clean}", []
    except ValueError:
        pass

    if not _host_matches_allowlist(clean, allowlist):
        return False, f"Host '{clean}' not in egress allowlist.", []

    # Resolve DNS once and verify EVERY resolved address is strictly globally routable
    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"DNS resolution failed for '{clean}': {exc}", []

    pinned: list[tuple[int, str]] = []
    seen_ips: set[str] = set()
    for info in infos:
        family = int(info[0])
        addr_str = str(info[4][0])
        ip = ipaddress.ip_address(addr_str)
        if _is_forbidden_ip(ip):
            return (
                False,
                f"Host '{clean}' resolved to forbidden non-global/internal/metadata IP {addr_str}.",
                [],
            )
        if addr_str not in seen_ips:
            seen_ips.add(addr_str)
            pinned.append((family, addr_str))

    if not pinned:
        return False, f"No usable global addresses resolved for '{clean}'.", []

    return True, "allowed", pinned


def is_host_allowed(host: str, allowlist: tuple[str, ...]) -> tuple[bool, str]:
    """Return (allowed, reason) checking allowlist AND rejecting non-global/metadata IPs."""
    ok, reason, _ = resolve_allowed_host(host, allowlist)
    return ok, reason


def _connect_pinned(targets: list[tuple[int, str]], port: int, timeout: float = 15.0) -> socket.socket:
    """Connect directly to a validated IP target without triggering a second DNS lookup."""
    last_exc: OSError | None = None
    for family, addr_str in targets:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((addr_str, port))
            return sock
        except OSError as exc:
            sock.close()
            last_exc = exc
    raise last_exc or OSError("Unable to connect to any validated upstream address.")


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_handler(allowlist: tuple[str, ...]) -> type[BaseHTTPRequestHandler]:
    class AllowlistProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_CONNECT(self) -> None:
            host, sep, port_s = self.path.rpartition(":")
            if not sep or not host or not port_s.isdigit():
                self.send_error(400, "Malformed CONNECT authority (host:443 required).")
                return
            port = int(port_s)
            if port != 443:
                self.send_error(403, f"Port {port} forbidden by Gritloop egress proxy (HTTPS 443 only).")
                return
            ok, reason, pinned = resolve_allowed_host(host, allowlist)
            if not ok:
                self.send_error(403, f"Gritloop Egress Proxy BLOCKED: {reason}")
                return
            try:
                upstream = _connect_pinned(pinned, port, timeout=15.0)
            except OSError as exc:
                self.send_error(502, f"Upstream connection failed: {exc}")
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            self._tunnel(self.connection, upstream)

        def _handle_http(self) -> None:
            parsed = urlsplit(self.path)
            host = parsed.hostname or ""
            ok, reason = is_host_allowed(host, allowlist)
            if not ok:
                self.send_error(403, f"Gritloop Egress Proxy BLOCKED: {reason}")
                return
            self.send_error(403, "Plaintext HTTP blocked; use HTTPS CONNECT.")

        do_GET = _handle_http
        do_POST = _handle_http
        do_PUT = _handle_http
        do_DELETE = _handle_http

        @staticmethod
        def _tunnel(client: socket.socket, upstream: socket.socket) -> None:
            sockets = [client, upstream]
            try:
                while True:
                    readable, _, _ = select.select(sockets, [], [], 30)
                    if not readable:
                        break
                    for sock in readable:
                        other = upstream if sock is client else client
                        data = sock.recv(8192)
                        if not data:
                            return
                        other.sendall(data)
            finally:
                upstream.close()

        def log_message(self, format: str, *args: Any) -> None:
            sys.stderr.write(f"[gritloop-egress] {format % args}\n")

    return AllowlistProxyHandler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gritloop sandbox egress allowlist proxy.")
    parser.add_argument("--bind", default="0.0.0.0", help="Bind address.")
    parser.add_argument("--port", type=int, default=3128, help="Listen port.")
    parser.add_argument(
        "--allow",
        default=os.environ.get("GRITLOOP_EGRESS_ALLOW", ",".join(DEFAULT_ALLOWLIST)),
        help="Comma-separated allowed hostnames.",
    )
    args = parser.parse_args(argv)
    allowlist = tuple(h.strip().lower() for h in args.allow.split(",") if h.strip())
    handler = make_handler(allowlist)
    with _ThreadedHTTPServer((args.bind, args.port), handler) as srv:
        print(f"Gritloop egress proxy listening on {args.bind}:{args.port} allow={allowlist}", file=sys.stderr)
        srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
