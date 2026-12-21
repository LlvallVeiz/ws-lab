"""Threaded WebSocket server (RFC 6455), stdlib only."""

from __future__ import annotations

import socket
import threading
from typing import Callable

from .connection import DEFAULT_MAX_MESSAGE_SIZE, WebSocketConnection
from .frames import CLOSE_GOING_AWAY, OP_BINARY, OP_TEXT, ConnectionClosed
from .handshake import HandshakeError, server_handshake

#: A handler receives the established connection and typically loops
#: on ``conn.recv_message()`` until :class:`ConnectionClosed`.
Handler = Callable[[WebSocketConnection], None]


class WebSocketServer:
    """A threaded WebSocket server.

    One accept thread plus one thread per connected client. Bind with
    ``port=0`` to let the OS pick a free port (handy for tests); the
    chosen port is available as :attr:`port` after construction.

    Example::

        def echo(conn):
            for opcode, payload in conn:
                conn.send_message(payload, opcode)

        with WebSocketServer("127.0.0.1", 8765, echo) as server:
            server.serve_forever()
    """

    def __init__(self, host: str, port: int, handler: Handler,
                 max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE):
        self.host = host
        self.handler = handler
        self.max_message_size = max_message_size
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(128)
        self._sock.settimeout(0.2)  # so shutdown() is noticed promptly
        self.port = self._sock.getsockname()[1]
        self._clients: set[WebSocketConnection] = set()
        self._clients_lock = threading.Lock()
        self._stopping = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> "WebSocketServer":
        """Start accepting in a background thread; returns self."""
        if self._accept_thread is None:
            self._accept_thread = threading.Thread(
                target=self._accept_loop, name="ws-lab-accept", daemon=True)
            self._accept_thread.start()
        return self

    def serve_forever(self) -> None:
        """Accept connections in the calling thread until shutdown()."""
        self._accept_loop()

    def shutdown(self) -> None:
        """Stop accepting, close all client connections, join threads."""
        self._stopping.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self._clients_lock:
            clients = list(self._clients)
        for conn in clients:
            conn.close(CLOSE_GOING_AWAY, "server shutting down", timeout=0.5)
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        for thread in self._client_threads:
            thread.join(timeout=1.0)

    def __enter__(self) -> "WebSocketServer":
        return self.start()

    def __exit__(self, *exc_info) -> None:
        self.shutdown()

    # -- clients -----------------------------------------------------------

    @property
    def clients(self) -> list[WebSocketConnection]:
        with self._clients_lock:
            return list(self._clients)

    def broadcast(self, payload: bytes | str,
                  exclude: WebSocketConnection | None = None) -> int:
        """Send a message to every connected client; returns send count.

        ``str`` payloads go out as text frames, ``bytes`` as binary.
        Clients that fail mid-send are dropped silently.
        """
        if isinstance(payload, str):
            opcode, data = OP_TEXT, payload.encode("utf-8")
        else:
            opcode, data = OP_BINARY, bytes(payload)
        sent = 0
        for conn in self.clients:
            if conn is exclude or conn.closed:
                continue
            try:
                conn.send_message(data, opcode)
                sent += 1
            except (OSError, ConnectionClosed):
                pass
        return sent

    # -- internals ---------------------------------------------------------

    def _accept_loop(self) -> None:
        while not self._stopping.is_set():
            try:
                client_sock, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break  # listening socket closed by shutdown()
            thread = threading.Thread(target=self._serve_client,
                                      args=(client_sock,), daemon=True)
            self._client_threads.append(thread)
            thread.start()

    def _serve_client(self, client_sock: socket.socket) -> None:
        try:
            client_sock.settimeout(10.0)  # handshake must not hang forever
            path, subprotocol, leftover = server_handshake(client_sock)
        except (HandshakeError, OSError):
            # server_handshake already answered HTTP 400 where possible.
            try:
                client_sock.close()
            except OSError:
                pass
            return
        client_sock.settimeout(None)
        conn = WebSocketConnection(
            client_sock, is_server=True,
            max_message_size=self.max_message_size,
            leftover=leftover, path=path, subprotocol=subprotocol)
        conn.server = self
        with self._clients_lock:
            self._clients.add(conn)
        try:
            self.handler(conn)
        except ConnectionClosed:
            pass
        except (OSError, Exception):  # handler bug must not kill the server
            pass
        finally:
            with self._clients_lock:
                self._clients.discard(conn)
            if not conn.closed:
                conn.close()


def echo_handler(conn: WebSocketConnection) -> None:
    """Echo every message back with the same opcode."""
    for opcode, payload in conn:
        conn.send_message(payload, opcode)


def chat_handler(conn: WebSocketConnection) -> None:
    """Broadcast every message to all *other* connected clients."""
    for opcode, payload in conn:
        if conn.server is not None:
            data = payload.decode("utf-8") if opcode == OP_TEXT else payload
            conn.server.broadcast(data, exclude=conn)
