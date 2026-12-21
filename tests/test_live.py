"""Live tests over localhost sockets (server bound to port 0)."""

import os
import socket
import threading
import unittest

from ws_lab import (
    OP_BINARY,
    OP_CONTINUATION,
    OP_TEXT,
    ConnectionClosed,
    ProtocolError,
    WebSocketClient,
    WebSocketServer,
    chat_handler,
    compute_accept,
    echo_handler,
)
from ws_lab.frames import (
    OP_CLOSE,
    decode_frame,
    encode_frame,
    parse_close_payload,
)
from ws_lab.handshake import parse_headers, read_http_block

MASK = b"\x37\xfa\x21\x3d"


def raw_handshake(port: int) -> socket.socket:
    """Open a raw socket and complete a valid client handshake by hand."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        b"Sec-WebSocket-Version: 13\r\n\r\n")
    block, _ = read_http_block(sock)
    assert b"101" in block.split(b"\r\n")[0], block
    return sock


def read_raw_frame(sock: socket.socket):
    buf = b""
    while True:
        try:
            frame, _ = decode_frame(buf)
            return frame
        except Exception:
            chunk = sock.recv(4096)
            if not chunk:
                raise AssertionError("socket closed before a full frame arrived")
            buf += chunk


class LiveServerTest(unittest.TestCase):
    def make_server(self, handler=echo_handler, **kwargs) -> WebSocketServer:
        server = WebSocketServer("127.0.0.1", 0, handler, **kwargs).start()
        self.addCleanup(server.shutdown)
        return server

    def connect(self, server: WebSocketServer, **kwargs) -> WebSocketClient:
        ws = WebSocketClient.connect("127.0.0.1", server.port, **kwargs)
        self.addCleanup(ws.close)
        return ws

    # -- happy paths -------------------------------------------------------

    def test_echo_text_binary_and_large(self):
        server = self.make_server()
        ws = self.connect(server)
        ws.send_text("hello")
        self.assertEqual(ws.recv_text(), "hello")
        ws.send_binary(b"\x00\x01\x02\xff")
        self.assertEqual(ws.recv_message(), (OP_BINARY, b"\x00\x01\x02\xff"))
        large = os.urandom(100 * 1024)
        ws.send_binary(large)
        self.assertEqual(ws.recv_message(), (OP_BINARY, large))

    def test_ping_gets_pong_with_identical_payload(self):
        server = self.make_server()
        ws = self.connect(server)
        pongs = []
        ws.on_pong = pongs.append
        ws.ping(b"abc123")
        ws.send_text("sync")  # pong is processed before this echo reply
        self.assertEqual(ws.recv_text(), "sync")
        self.assertEqual(pongs, [b"abc123"])

    def test_fragmented_message_with_interleaved_ping(self):
        server = self.make_server()
        ws = self.connect(server)
        pongs = []
        ws.on_pong = pongs.append
        ws.send_frame(b"Hel", opcode=OP_TEXT, fin=False)
        ws.ping(b"pp")  # control frames may interleave (section 5.4)
        ws.send_frame(b"lo", opcode=OP_CONTINUATION, fin=True)
        self.assertEqual(ws.recv_text(), "Hello")
        self.assertEqual(pongs, [b"pp"])

    def test_broadcast_to_two_clients(self):
        server = self.make_server(chat_handler)
        alice = self.connect(server)
        bob = self.connect(server)
        alice.send_text("hi everyone")
        self.assertEqual(bob.recv_text(), "hi everyone")
        # Server-initiated broadcast reaches both.
        self.assertEqual(server.broadcast("announcement"), 2)
        self.assertEqual(alice.recv_text(), "announcement")
        self.assertEqual(bob.recv_text(), "announcement")

    # -- close handshake ---------------------------------------------------

    def test_close_code_propagates_to_server(self):
        seen = []

        def handler(conn):
            try:
                while True:
                    conn.recv_message()
            except ConnectionClosed as exc:
                seen.append((exc.code, exc.reason))

        server = self.make_server(handler)
        ws = self.connect(server)
        ws.close(code=1000, reason="done here")
        # The handler thread records the close asynchronously.
        for _ in range(100):
            if seen:
                break
            threading.Event().wait(0.02)
        self.assertEqual(seen, [(1000, "done here")])

    def test_server_initiated_close_code_propagates_to_client(self):
        def handler(conn):
            conn.recv_message()
            conn.close(code=1001, reason="going away")

        server = self.make_server(handler)
        ws = self.connect(server)
        ws.send_text("trigger")
        with self.assertRaises(ConnectionClosed) as ctx:
            ws.recv_message()
        self.assertEqual(ctx.exception.code, 1001)
        self.assertEqual(ctx.exception.reason, "going away")

    # -- protocol violations -------------------------------------------------

    def test_unmasked_client_frame_rejected_close_1002(self):
        server = self.make_server()
        sock = raw_handshake(server.port)
        self.addCleanup(sock.close)
        sock.sendall(encode_frame(b"hi", OP_TEXT))  # no mask: illegal
        frame = read_raw_frame(sock)
        self.assertEqual(frame.opcode, OP_CLOSE)
        self.assertEqual(parse_close_payload(frame.payload)[0], 1002)

    def test_invalid_utf8_text_close_1007(self):
        server = self.make_server()
        sock = raw_handshake(server.port)
        self.addCleanup(sock.close)
        sock.sendall(encode_frame(b"\xff\xfe\xfd", OP_TEXT, mask_key=MASK))
        frame = read_raw_frame(sock)
        self.assertEqual(frame.opcode, OP_CLOSE)
        self.assertEqual(parse_close_payload(frame.payload)[0], 1007)

    def test_oversized_message_close_1009(self):
        server = self.make_server(max_message_size=1024)
        ws = self.connect(server)
        ws.send_binary(b"x" * 2048)
        with self.assertRaises(ConnectionClosed) as ctx:
            ws.recv_message()
        self.assertEqual(ctx.exception.code, 1009)

    def test_masked_server_frame_rejected_by_client(self):
        # A fake server that handshakes correctly, then illegally masks.
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        received_close = []

        def fake_server():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                block, _ = read_http_block(conn)
                _line, headers = parse_headers(block)
                accept = compute_accept(headers["sec-websocket-key"])
                conn.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: " + accept.encode() + b"\r\n\r\n")
                conn.sendall(encode_frame(b"illegal", OP_TEXT, mask_key=MASK))
                frame = read_raw_frame(conn)  # client's close reply
                received_close.append(parse_close_payload(frame.payload)[0])

        thread = threading.Thread(target=fake_server, daemon=True)
        thread.start()
        ws = WebSocketClient.connect("127.0.0.1", port)
        self.addCleanup(ws.close)
        with self.assertRaises(ProtocolError):
            ws.recv_message()
        thread.join(timeout=5)
        self.assertEqual(received_close, [1002])


if __name__ == "__main__":
    unittest.main()
