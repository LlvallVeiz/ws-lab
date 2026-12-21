"""WebSocket frame codec (RFC 6455 section 5).

Wire format of one frame::

     0                   1                   2                   3
     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-------+-+-------------+-------------------------------+
    |F|R|R|R| opcode|M| Payload len |    Extended payload length    |
    |I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
    |N|V|V|V|       |S|             |   (if payload len==126/127)   |
    | |1|2|3|       |K|             |                               |
    +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
    |     Extended payload length continued, if payload len == 127  |
    + - - - - - - - - - - - - - - - +-------------------------------+
    |                               |Masking-key, if MASK set to 1  |
    +-------------------------------+-------------------------------+
    | Masking-key (continued)       |          Payload Data         |
    +-------------------------------- - - - - - - - - - - - - - - - +
    :                     Payload Data continued ...                :
    + - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +

Payload length encoding (section 5.2):
  * 0-125   -> the length itself in the 7-bit field
  * 126     -> followed by a 16-bit big-endian length
  * 127     -> followed by a 64-bit big-endian length (top bit must be 0)

The minimal number of bytes MUST be used to encode the length.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

# Opcodes (RFC 6455 section 5.2 / 11.8)
OP_CONTINUATION = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

DATA_OPCODES = frozenset({OP_CONTINUATION, OP_TEXT, OP_BINARY})
CONTROL_OPCODES = frozenset({OP_CLOSE, OP_PING, OP_PONG})
KNOWN_OPCODES = DATA_OPCODES | CONTROL_OPCODES

# Close status codes (RFC 6455 section 7.4)
CLOSE_NORMAL = 1000
CLOSE_GOING_AWAY = 1001
CLOSE_PROTOCOL_ERROR = 1002
CLOSE_UNSUPPORTED_DATA = 1003
CLOSE_NO_STATUS = 1005      # reserved: must never be sent on the wire
CLOSE_ABNORMAL = 1006       # reserved: must never be sent on the wire
CLOSE_INVALID_PAYLOAD = 1007
CLOSE_POLICY_VIOLATION = 1008
CLOSE_MESSAGE_TOO_BIG = 1009
CLOSE_TLS_HANDSHAKE = 1015  # reserved: must never be sent on the wire

#: Hard cap on a single frame's payload we are willing to buffer.
#: Anything announcing more than this is refused with close code 1009
#: before we try to read it into memory.
MAX_FRAME_PAYLOAD = 64 * 1024 * 1024


class WebSocketError(Exception):
    """Base class for all ws_lab errors."""


class ProtocolError(WebSocketError):
    """The peer violated RFC 6455. ``close_code`` is what we send back."""

    def __init__(self, message: str, close_code: int = CLOSE_PROTOCOL_ERROR):
        super().__init__(message)
        self.close_code = close_code


class ConnectionClosed(WebSocketError):
    """The connection is closed (cleanly or otherwise)."""

    def __init__(self, code: int = CLOSE_ABNORMAL, reason: str = ""):
        super().__init__(f"connection closed: code={code} reason={reason!r}")
        self.code = code
        self.reason = reason


class IncompleteFrame(WebSocketError):
    """Not enough bytes yet to decode a complete frame."""


@dataclass
class Frame:
    fin: bool
    opcode: int
    payload: bytes = b""
    rsv: int = 0          # RSV1|RSV2|RSV3 packed as bits 0b100/0b010/0b001
    masked: bool = False

    @property
    def is_control(self) -> bool:
        return self.opcode in CONTROL_OPCODES


def apply_mask(data: bytes, mask_key: bytes) -> bytes:
    """XOR ``data`` with the repeating 4-byte masking key (section 5.3).

    Masking and unmasking are the same operation.
    """
    if len(mask_key) != 4:
        raise ValueError("masking key must be exactly 4 bytes")
    return bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))


def encode_frame(payload: bytes = b"", opcode: int = OP_TEXT, fin: bool = True,
                 mask_key: bytes | None = None) -> bytes:
    """Encode one frame. Pass ``mask_key`` (4 bytes) to mask (clients must).

    A ``mask_key`` of ``b"random"`` is not special; callers wanting a
    fresh random key should pass ``os.urandom(4)``.
    """
    if opcode not in KNOWN_OPCODES:
        raise ValueError(f"unknown opcode: {opcode}")
    payload = bytes(payload)
    first = (0x80 if fin else 0x00) | opcode
    mask_bit = 0x80 if mask_key is not None else 0x00
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", first, mask_bit | length)
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", first, mask_bit | 126, length)
    else:
        header = struct.pack("!BBQ", first, mask_bit | 127, length)
    if mask_key is None:
        return header + payload
    return header + mask_key + apply_mask(payload, mask_key)


def _parse_header(data: bytes) -> tuple[Frame, int, bytes | None, int]:
    """Parse a frame header from the front of ``data``.

    Returns ``(frame-with-empty-payload, payload_length, mask_key,
    header_size)``. Raises :class:`IncompleteFrame` if ``data`` is too
    short, :class:`ProtocolError` for non-minimal length encodings and
    a set most-significant bit in a 64-bit length.
    """
    if len(data) < 2:
        raise IncompleteFrame("need at least 2 header bytes")
    b0, b1 = data[0], data[1]
    fin = bool(b0 & 0x80)
    rsv = (b0 >> 4) & 0x7
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    offset = 2
    if length == 126:
        if len(data) < offset + 2:
            raise IncompleteFrame("truncated 16-bit length")
        (length,) = struct.unpack_from("!H", data, offset)
        offset += 2
        if length < 126:
            raise ProtocolError("non-minimal payload length encoding")
    elif length == 127:
        if len(data) < offset + 8:
            raise IncompleteFrame("truncated 64-bit length")
        (length,) = struct.unpack_from("!Q", data, offset)
        offset += 8
        if length & (1 << 63):
            raise ProtocolError("64-bit payload length has MSB set")
        if length <= 0xFFFF:
            raise ProtocolError("non-minimal payload length encoding")
    mask_key = None
    if masked:
        if len(data) < offset + 4:
            raise IncompleteFrame("truncated masking key")
        mask_key = data[offset:offset + 4]
        offset += 4
    frame = Frame(fin=fin, opcode=opcode, rsv=rsv, masked=masked)
    return frame, length, mask_key, offset


def decode_frame(data: bytes) -> tuple[Frame, int]:
    """Decode one frame from ``data``; return ``(frame, bytes_consumed)``.

    Raises :class:`IncompleteFrame` if ``data`` does not yet hold the
    whole frame. The payload is returned unmasked.
    """
    frame, length, mask_key, offset = _parse_header(data)
    if len(data) < offset + length:
        raise IncompleteFrame(
            f"frame payload truncated: have {len(data) - offset}, want {length}")
    payload = data[offset:offset + length]
    if mask_key is not None:
        payload = apply_mask(payload, mask_key)
    frame.payload = payload
    return frame, offset + length


def validate_frame(frame: Frame, *, expect_masked: bool) -> None:
    """Enforce the section 5 rules that depend on the peer's role.

    ``expect_masked`` is True on the server side (clients MUST mask,
    section 5.1) and False on the client side (servers MUST NOT mask).
    Raises :class:`ProtocolError` (close code 1002) on any violation.
    """
    if frame.rsv != 0:
        raise ProtocolError(
            f"RSV bits set ({frame.rsv:03b}) but no extension negotiated")
    if frame.opcode not in KNOWN_OPCODES:
        raise ProtocolError(f"unknown opcode: {frame.opcode}")
    if expect_masked and not frame.masked:
        raise ProtocolError("client frame was not masked")
    if not expect_masked and frame.masked:
        raise ProtocolError("server frame must not be masked")
    if frame.is_control:
        if not frame.fin:
            raise ProtocolError("control frame must not be fragmented")
        if len(frame.payload) > 125:
            raise ProtocolError("control frame payload exceeds 125 bytes")


def build_close_payload(code: int = CLOSE_NORMAL, reason: str = "") -> bytes:
    """Encode a close frame body: 2-byte code + UTF-8 reason (section 5.5.1)."""
    if code in (CLOSE_NO_STATUS, CLOSE_ABNORMAL, CLOSE_TLS_HANDSHAKE) or code < 1000:
        raise ValueError(f"close code {code} must not be sent on the wire")
    body = struct.pack("!H", code) + reason.encode("utf-8")
    if len(body) > 125:
        raise ValueError("close reason too long (frame payload must be <= 125)")
    return body


def parse_close_payload(payload: bytes) -> tuple[int, str]:
    """Decode a close frame body into ``(code, reason)``.

    An empty body means "no status received" (1005, reported locally
    only). A 1-byte body or an invalid/reserved code is a protocol error.
    """
    if len(payload) == 0:
        return CLOSE_NO_STATUS, ""
    if len(payload) == 1:
        raise ProtocolError("close frame payload of 1 byte is invalid")
    (code,) = struct.unpack_from("!H", payload)
    if code < 1000 or code in (CLOSE_NO_STATUS, CLOSE_ABNORMAL, CLOSE_TLS_HANDSHAKE):
        raise ProtocolError(f"invalid close code on wire: {code}")
    try:
        reason = payload[2:].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("close reason is not valid UTF-8",
                            CLOSE_INVALID_PAYLOAD) from exc
    return code, reason


class MessageAssembler:
    """Reassembles fragmented data messages (section 5.4).

    Feed data/continuation frames; returns ``(opcode, payload)`` once a
    complete message is available, else ``None``. Control frames are
    handled by the connection layer and may be interleaved between
    fragments -- they must not be fed here.
    """

    def __init__(self, max_message_size: int | None = None):
        self.max_message_size = max_message_size
        self._opcode: int | None = None
        self._chunks: list[bytes] = []
        self._size = 0

    @property
    def in_fragmented_message(self) -> bool:
        return self._opcode is not None

    def feed(self, frame: Frame) -> tuple[int, bytes] | None:
        if frame.opcode in (OP_TEXT, OP_BINARY):
            if self.in_fragmented_message:
                raise ProtocolError(
                    "new data frame before fragmented message finished")
            if frame.fin:
                self._check_size(len(frame.payload))
                return frame.opcode, frame.payload
            self._opcode = frame.opcode
            self._chunks = [frame.payload]
            self._size = len(frame.payload)
            self._check_size(self._size)
            return None
        if frame.opcode == OP_CONTINUATION:
            if not self.in_fragmented_message:
                raise ProtocolError("continuation frame with no message in progress")
            self._chunks.append(frame.payload)
            self._size += len(frame.payload)
            self._check_size(self._size)
            if not frame.fin:
                return None
            opcode, payload = self._opcode, b"".join(self._chunks)
            self._opcode, self._chunks, self._size = None, [], 0
            return opcode, payload
        raise ProtocolError(f"control frame fed to assembler: opcode {frame.opcode}")

    def _check_size(self, size: int) -> None:
        if self.max_message_size is not None and size > self.max_message_size:
            raise ProtocolError(
                f"message size {size} exceeds limit {self.max_message_size}",
                CLOSE_MESSAGE_TOO_BIG)


def random_mask_key() -> bytes:
    """A fresh unpredictable masking key (section 5.3)."""
    return os.urandom(4)
