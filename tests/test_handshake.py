"""Handshake tests: RFC 6455 section 1.3 vector + live rejection cases."""

import socket
import unittest

from ws_lab import WebSocketClient, WebSocketServer, compute_accept, echo_handler
from ws_lab.handshake import read_http_block

# The worked example from RFC 6455 section 1.3.
RFC_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
RFC_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def raw_request(port: int, request: bytes) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(request)
    block, _leftover = read_http_block(sock)
    return sock, block


def upgrade_request(key: str = RFC_KEY, version: str = "13",
                    extra: bytes = b"") -> bytes:
    return (
        b"GET /chat HTTP/1.1\r\n"
        b"Host: 127.0.0.1\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Key: " + key.encode() + b"\r\n"
        b"Sec-WebSocket-Version: " + version.encode() + b"\r\n"
        + extra + b"\r\n"
    )


class AcceptKeyTest(unittest.TestCase):
    def test_rfc6455_section_1_3_vector(self):
        self.assertEqual(compute_accept(RFC_KEY), RFC_ACCEPT)


class ServerHandshakeTest(unittest.TestCase):
    def setUp(self):
        self.server = WebSocketServer("127.0.0.1", 0, echo_handler).start()
        self.addCleanup(self.server.shutdown)

    def test_valid_handshake_gets_101_and_rfc_accept(self):
        sock, block = raw_request(self.server.port, upgrade_request())
        self.addCleanup(sock.close)
        self.assertIn(b"101 Switching Protocols", block)
        self.assertIn(b"Sec-WebSocket-Accept: " + RFC_ACCEPT.encode(), block)

    def test_missing_upgrade_rejected_400(self):
        sock, block = raw_request(
            self.server.port,
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        self.addCleanup(sock.close)
        self.assertIn(b"400 Bad Request", block)

    def test_wrong_version_rejected_400(self):
        sock, block = raw_request(self.server.port, upgrade_request(version="12"))
        self.addCleanup(sock.close)
        self.assertIn(b"400 Bad Request", block)

    def test_missing_key_rejected_400(self):
        request = (
            b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n")
        sock, block = raw_request(self.server.port, request)
        self.addCleanup(sock.close)
        self.assertIn(b"400 Bad Request", block)

    def test_first_offered_subprotocol_echoed(self):
        with WebSocketClient.connect(
                "127.0.0.1", self.server.port,
                subprotocols=["chat", "superchat"]) as ws:
            self.assertEqual(ws.subprotocol, "chat")

    def test_no_subprotocol_offered_none_selected(self):
        with WebSocketClient.connect("127.0.0.1", self.server.port) as ws:
            self.assertIsNone(ws.subprotocol)


if __name__ == "__main__":
    unittest.main()
