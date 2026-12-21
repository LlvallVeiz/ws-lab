"""HTTP Upgrade opening handshake (RFC 6455 section 4).

The server proves it understood the upgrade by returning::

    Sec-WebSocket-Accept = base64( SHA-1( Sec-WebSocket-Key
                                          + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" ) )

where the GUID is the fixed string from section 1.3 of the RFC.
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket

from .frames import WebSocketError

#: Fixed GUID from RFC 6455 section 1.3, concatenated with the client key.
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

#: Refuse header blocks larger than this (defence against slow-loris peers).
MAX_HEADER_BYTES = 64 * 1024


class HandshakeError(WebSocketError):
    """The opening handshake was malformed or failed validation."""


def compute_accept(key: str) -> str:
    """Compute the Sec-WebSocket-Accept value for a client key."""
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def generate_key() -> str:
    """A fresh Sec-WebSocket-Key: base64 of 16 random bytes (section 4.1)."""
    return base64.b64encode(os.urandom(16)).decode("ascii")


def parse_headers(block: bytes) -> tuple[str, dict[str, str]]:
    """Parse an HTTP start line + headers.

    Returns ``(start_line, headers)`` with header names lower-cased.
    Repeated headers are joined with ", " (as HTTP list headers allow).
    """
    text = block.decode("iso-8859-1")
    lines = text.split("\r\n")
    start_line = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise HandshakeError(f"malformed header line: {line!r}")
        key = name.strip().lower()
        value = value.strip()
        headers[key] = f"{headers[key]}, {value}" if key in headers else value
    return start_line, headers


def _header_tokens(headers: dict[str, str], name: str) -> set[str]:
    return {tok.strip().lower() for tok in headers.get(name, "").split(",") if tok.strip()}


def read_http_block(sock: socket.socket, leftover: bytes = b"") -> tuple[bytes, bytes]:
    """Read until the blank line ending the HTTP headers.

    Returns ``(header_block_without_trailing_crlfcrlf, leftover_bytes)``
    where leftover is anything already read past the headers (could be
    the start of the first WebSocket frame).
    """
    buf = leftover
    while b"\r\n\r\n" not in buf:
        if len(buf) > MAX_HEADER_BYTES:
            raise HandshakeError("HTTP headers too large")
        chunk = sock.recv(4096)
        if not chunk:
            raise HandshakeError("connection closed during handshake")
        buf += chunk
    block, _, rest = buf.partition(b"\r\n\r\n")
    return block, rest


def _send_bad_request(sock: socket.socket, message: str) -> None:
    body = message.encode("utf-8", "replace")
    response = (
        b"HTTP/1.1 400 Bad Request\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n" + body
    )
    try:
        sock.sendall(response)
    except OSError:
        pass


def server_handshake(sock: socket.socket) -> tuple[str, str | None, bytes]:
    """Run the server side of the opening handshake on ``sock``.

    Validates (section 4.2.1): GET method, ``Upgrade: websocket``,
    ``Connection`` containing ``Upgrade``, ``Sec-WebSocket-Version: 13``
    and a present, well-formed ``Sec-WebSocket-Key`` (base64 of 16
    bytes). Any failure is answered with HTTP 400 and raised as
    :class:`HandshakeError`.

    Returns ``(path, subprotocol, leftover)``. Subprotocol handling is
    deliberately minimal: the first protocol the client offered is
    echoed back, or ``None`` if it offered none.
    """
    try:
        block, leftover = read_http_block(sock)
        start_line, headers = parse_headers(block)
        parts = start_line.split(" ")
        if len(parts) != 3 or parts[0] != "GET":
            raise HandshakeError(f"expected a GET request, got: {start_line!r}")
        path, version = parts[1], parts[2]
        if not version.startswith("HTTP/1."):
            raise HandshakeError(f"unsupported HTTP version: {version}")
        if "websocket" not in _header_tokens(headers, "upgrade"):
            raise HandshakeError("missing 'Upgrade: websocket' header")
        if "upgrade" not in _header_tokens(headers, "connection"):
            raise HandshakeError("Connection header does not contain 'Upgrade'")
        if headers.get("sec-websocket-version", "").strip() != "13":
            raise HandshakeError("Sec-WebSocket-Version must be 13")
        key = headers.get("sec-websocket-key", "").strip()
        if not key:
            raise HandshakeError("missing Sec-WebSocket-Key header")
        try:
            raw_key = base64.b64decode(key, validate=True)
        except Exception as exc:
            raise HandshakeError("Sec-WebSocket-Key is not valid base64") from exc
        if len(raw_key) != 16:
            raise HandshakeError("Sec-WebSocket-Key must decode to 16 bytes")
    except HandshakeError as exc:
        _send_bad_request(sock, str(exc))
        raise

    offered = [p.strip() for p in
               headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
    subprotocol = offered[0] if offered else None
    lines = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Accept: {compute_accept(key)}",
    ]
    if subprotocol:
        lines.append(f"Sec-WebSocket-Protocol: {subprotocol}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    return path, subprotocol, leftover


def client_handshake(sock: socket.socket, host: str, path: str = "/",
                     subprotocols: list[str] | None = None) -> tuple[str | None, bytes]:
    """Run the client side of the opening handshake on ``sock``.

    Sends the upgrade request and validates the 101 response, including
    that Sec-WebSocket-Accept matches the key we sent (section 4.2.2).
    Returns ``(subprotocol, leftover)``.
    """
    key = generate_key()
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    if subprotocols:
        lines.append("Sec-WebSocket-Protocol: " + ", ".join(subprotocols))
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))

    block, leftover = read_http_block(sock)
    start_line, headers = parse_headers(block)
    parts = start_line.split(" ", 2)
    if len(parts) < 2 or parts[1] != "101":
        raise HandshakeError(f"server did not accept upgrade: {start_line!r}")
    if "websocket" not in _header_tokens(headers, "upgrade"):
        raise HandshakeError("response missing 'Upgrade: websocket'")
    if "upgrade" not in _header_tokens(headers, "connection"):
        raise HandshakeError("response Connection header lacks 'Upgrade'")
    accept = headers.get("sec-websocket-accept", "").strip()
    if accept != compute_accept(key):
        raise HandshakeError("Sec-WebSocket-Accept does not match our key")
    subprotocol = headers.get("sec-websocket-protocol", "").strip() or None
    if subprotocol is not None and subprotocols and subprotocol not in subprotocols:
        raise HandshakeError(f"server selected unoffered subprotocol: {subprotocol!r}")
    return subprotocol, leftover
