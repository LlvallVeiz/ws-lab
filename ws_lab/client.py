"""WebSocket client (RFC 6455), stdlib only. Plain ``ws://`` only --
there is deliberately no TLS (``wss://``) support in this project."""

from __future__ import annotations

import socket
from urllib.parse import urlparse

from .connection import DEFAULT_MAX_MESSAGE_SIZE, WebSocketConnection
from .handshake import client_handshake


class WebSocketClient(WebSocketConnection):
    """A client connection; construct via :meth:`connect` / :meth:`connect_url`.

    Example::

        with WebSocketClient.connect("127.0.0.1", 8765) as ws:
            ws.send_text("hello")
            print(ws.recv_text())
    """

    @classmethod
    def connect(cls, host: str, port: int, path: str = "/",
                subprotocols: list[str] | None = None,
                timeout: float | None = 10.0,
                max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE
                ) -> "WebSocketClient":
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            host_header = host if port in (80, 443) else f"{host}:{port}"
            subprotocol, leftover = client_handshake(
                sock, host_header, path, subprotocols)
        except Exception:
            sock.close()
            raise
        sock.settimeout(None)
        return cls(sock, is_server=False, max_message_size=max_message_size,
                   leftover=leftover, path=path, subprotocol=subprotocol)

    @classmethod
    def connect_url(cls, url: str, **kwargs) -> "WebSocketClient":
        """Connect to a ``ws://host[:port][/path]`` URL."""
        parsed = urlparse(url)
        if parsed.scheme == "wss":
            raise ValueError("wss:// (TLS) is not supported by ws_lab")
        if parsed.scheme != "ws" or not parsed.hostname:
            raise ValueError(f"expected a ws:// URL, got: {url!r}")
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        return cls.connect(parsed.hostname, parsed.port or 80, path, **kwargs)
