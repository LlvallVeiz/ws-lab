"""A single established WebSocket connection (either role).

Implements the section 5/6/7 runtime behaviour on top of the frame
codec: fragmentation reassembly, automatic pong replies to pings,
the close handshake, UTF-8 validation of text messages and a
configurable maximum message size.
"""

from __future__ import annotations

import socket
import threading
from typing import Callable

from .frames import (
    CLOSE_ABNORMAL,
    CLOSE_INVALID_PAYLOAD,
    CLOSE_MESSAGE_TOO_BIG,
    CLOSE_NORMAL,
    MAX_FRAME_PAYLOAD,
    OP_BINARY,
    OP_CLOSE,
    OP_CONTINUATION,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    ConnectionClosed,
    Frame,
    MessageAssembler,
    ProtocolError,
    build_close_payload,
    decode_frame,
    encode_frame,
    parse_close_payload,
    random_mask_key,
    validate_frame,
)

#: Default ceiling for one complete (reassembled) message: 16 MiB.
DEFAULT_MAX_MESSAGE_SIZE = 16 * 1024 * 1024


class WebSocketConnection:
    """One WebSocket connection over an already-handshaken socket.

    ``is_server`` decides the masking rules: servers must not mask and
    must reject unmasked client frames; clients must mask every frame
    and must reject masked server frames (RFC 6455 section 5.1).

    ``on_pong`` (optional) is called with the payload of every pong
    received, which is how callers observe ping replies since pongs
    are otherwise consumed internally.
    """

    def __init__(self, sock: socket.socket, *, is_server: bool,
                 max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
                 leftover: bytes = b"", path: str = "/",
                 subprotocol: str | None = None):
        self.sock = sock
        self.is_server = is_server
        self.max_message_size = max_message_size
        self.path = path
        self.subprotocol = subprotocol
        self.server = None  # set by WebSocketServer for broadcast access
        self.on_pong: Callable[[bytes], None] | None = None
        self._buffer = bytearray(leftover)
        self._assembler = MessageAssembler(max_message_size)
        self._send_lock = threading.Lock()
        self._close_sent = False
        self._closed = False
        self.close_code: int | None = None
        self.close_reason = ""

    # -- low-level IO ----------------------------------------------------

    def _recv_exactly(self, count: int) -> bytes:
        while len(self._buffer) < count:
            chunk = self.sock.recv(max(65536, count - len(self._buffer)))
            if not chunk:
                raise ConnectionClosed(CLOSE_ABNORMAL, "TCP connection dropped")
            self._buffer += chunk
        out = bytes(self._buffer[:count])
        del self._buffer[:count]
        return out

    def _read_frame(self) -> Frame:
        """Read and validate exactly one frame from the wire."""
        # Read the 2-byte base header first so we know how much more
        # header (extended length + masking key) follows, then read
        # the payload. decode_frame does the actual parsing; we just
        # need to know how many bytes to pull from the socket.
        head = self._recv_exactly(2)
        length_code = head[1] & 0x7F
        extra = 0
        if length_code == 126:
            extra += 2
        elif length_code == 127:
            extra += 8
        if head[1] & 0x80:
            extra += 4
        rest = self._recv_exactly(extra) if extra else b""
        header = head + rest
        # Peek at the declared payload length before reading the body,
        # so an absurd announced length is refused (1009) up front.
        # decode_frame on the header alone raises IncompleteFrame with
        # the length known only internally, so compute it directly:
        if length_code < 126:
            payload_len = length_code
        elif length_code == 126:
            payload_len = int.from_bytes(rest[:2], "big")
        else:
            payload_len = int.from_bytes(rest[:8], "big")
        if payload_len > MAX_FRAME_PAYLOAD:
            raise ProtocolError(
                f"frame payload {payload_len} exceeds hard cap "
                f"{MAX_FRAME_PAYLOAD}", CLOSE_MESSAGE_TOO_BIG)
        body = self._recv_exactly(payload_len) if payload_len else b""
        frame, _ = decode_frame(header + body)
        validate_frame(frame, expect_masked=self.is_server)
        return frame

    def send_frame(self, payload: bytes = b"", opcode: int = OP_TEXT,
                   fin: bool = True) -> None:
        """Send one raw frame (masking applied automatically for clients)."""
        mask_key = None if self.is_server else random_mask_key()
        data = encode_frame(payload, opcode=opcode, fin=fin, mask_key=mask_key)
        with self._send_lock:
            if self._closed:
                raise ConnectionClosed(self.close_code or CLOSE_ABNORMAL,
                                       "connection already closed")
            self.sock.sendall(data)

    # -- sending messages --------------------------------------------------

    def send_message(self, payload: bytes, opcode: int = OP_BINARY,
                     fragment_size: int | None = None) -> None:
        """Send a complete data message, optionally fragmented.

        With ``fragment_size`` set, the message goes out as a first
        frame (text/binary, FIN=0), zero or more continuation frames,
        and a final continuation with FIN=1 (section 5.4).
        """
        payload = bytes(payload)
        if fragment_size is None or len(payload) <= fragment_size:
            self.send_frame(payload, opcode=opcode, fin=True)
            return
        if fragment_size <= 0:
            raise ValueError("fragment_size must be positive")
        chunks = [payload[i:i + fragment_size]
                  for i in range(0, len(payload), fragment_size)]
        for index, chunk in enumerate(chunks):
            frame_opcode = opcode if index == 0 else OP_CONTINUATION
            self.send_frame(chunk, opcode=frame_opcode,
                            fin=index == len(chunks) - 1)

    def send_text(self, text: str, fragment_size: int | None = None) -> None:
        self.send_message(text.encode("utf-8"), OP_TEXT, fragment_size)

    def send_binary(self, data: bytes, fragment_size: int | None = None) -> None:
        self.send_message(data, OP_BINARY, fragment_size)

    def ping(self, payload: bytes = b"") -> None:
        if len(payload) > 125:
            raise ValueError("ping payload must be <= 125 bytes")
        self.send_frame(payload, opcode=OP_PING)

    def pong(self, payload: bytes = b"") -> None:
        if len(payload) > 125:
            raise ValueError("pong payload must be <= 125 bytes")
        self.send_frame(payload, opcode=OP_PONG)

    # -- receiving ---------------------------------------------------------

    def recv_message(self) -> tuple[int, bytes]:
        """Receive one complete data message as ``(opcode, payload)``.

        Control frames are handled internally along the way: pings get
        an automatic pong with the identical payload (section 5.5.2),
        pongs are reported via ``on_pong``, and a close frame completes
        the close handshake and raises :class:`ConnectionClosed` with
        the peer's code/reason. Protocol violations send the matching
        close code (1002/1007/1009) and raise.
        """
        while True:
            try:
                frame = self._read_frame()
            except ProtocolError as exc:
                self._fail(exc.close_code, str(exc))
                raise
            if frame.opcode == OP_PING:
                # Pong MUST carry the identical payload (section 5.5.3).
                try:
                    self.pong(frame.payload)
                except (OSError, ConnectionClosed):
                    pass
                continue
            if frame.opcode == OP_PONG:
                if self.on_pong is not None:
                    self.on_pong(frame.payload)
                continue
            if frame.opcode == OP_CLOSE:
                try:
                    code, reason = parse_close_payload(frame.payload)
                except ProtocolError as exc:
                    self._fail(exc.close_code, str(exc))
                    raise
                self.close_code, self.close_reason = code, reason
                # Echo the close frame if we have not sent one yet
                # (section 7.1.2), then the connection is done.
                if not self._close_sent:
                    self._send_close_quietly(code if code != 1005 else CLOSE_NORMAL,
                                             reason)
                self._shutdown_socket()
                raise ConnectionClosed(code, reason)
            # Data or continuation frame.
            try:
                result = self._assembler.feed(frame)
            except ProtocolError as exc:
                self._fail(exc.close_code, str(exc))
                raise
            if result is None:
                continue
            opcode, payload = result
            if opcode == OP_TEXT:
                try:
                    payload.decode("utf-8")
                except UnicodeDecodeError as exc:
                    error = ProtocolError("text message is not valid UTF-8",
                                          CLOSE_INVALID_PAYLOAD)
                    self._fail(error.close_code, str(error))
                    raise error from exc
            return opcode, payload

    def recv_text(self) -> str:
        opcode, payload = self.recv_message()
        if opcode != OP_TEXT:
            raise ProtocolError(f"expected text message, got opcode {opcode}")
        return payload.decode("utf-8")

    def __iter__(self):
        """Iterate over incoming ``(opcode, payload)`` messages."""
        while True:
            try:
                yield self.recv_message()
            except ConnectionClosed:
                return

    # -- closing -----------------------------------------------------------

    def _send_close_quietly(self, code: int, reason: str) -> None:
        if self._close_sent:
            return
        self._close_sent = True
        try:
            payload = build_close_payload(code, reason[:120])
        except ValueError:
            payload = build_close_payload(code, "")
        mask_key = None if self.is_server else random_mask_key()
        try:
            with self._send_lock:
                self.sock.sendall(encode_frame(payload, opcode=OP_CLOSE,
                                               mask_key=mask_key))
        except OSError:
            pass

    def _fail(self, code: int, reason: str) -> None:
        """Send a close frame for a protocol failure and tear down."""
        self.close_code, self.close_reason = code, reason
        self._send_close_quietly(code, reason)
        self._shutdown_socket()

    def _shutdown_socket(self) -> None:
        self._closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def close(self, code: int = CLOSE_NORMAL, reason: str = "",
              timeout: float = 2.0) -> None:
        """Run the closing handshake (section 7.1) and close the socket.

        Sends a close frame, then briefly waits for the peer's echoing
        close frame before tearing the TCP connection down. Safe to
        call more than once.
        """
        if self._closed:
            return
        self.close_code, self.close_reason = code, reason
        self._send_close_quietly(code, reason)
        # Wait (briefly) for the peer's close echo. Any data messages
        # arriving meanwhile are discarded.
        try:
            self.sock.settimeout(timeout)
            while True:
                frame = self._read_frame()
                if frame.opcode == OP_CLOSE:
                    peer_code, peer_reason = parse_close_payload(frame.payload)
                    self.close_code, self.close_reason = peer_code, peer_reason
                    break
                if frame.opcode == OP_PING:
                    self.pong(frame.payload)
        except (OSError, ProtocolError, ConnectionClosed):
            pass
        finally:
            self._shutdown_socket()

    @property
    def closed(self) -> bool:
        return self._closed

    def __enter__(self) -> "WebSocketConnection":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
