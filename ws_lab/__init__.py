"""ws_lab -- a WebSocket (RFC 6455) server + client from scratch.

Python standard library only: sockets, hashlib, base64, struct,
threading. No TLS, no extensions; see README.md for the full list of
what is and is not implemented.
"""

from .client import WebSocketClient
from .connection import WebSocketConnection
from .frames import (
    CLOSE_GOING_AWAY,
    CLOSE_INVALID_PAYLOAD,
    CLOSE_MESSAGE_TOO_BIG,
    CLOSE_NORMAL,
    CLOSE_PROTOCOL_ERROR,
    OP_BINARY,
    OP_CLOSE,
    OP_CONTINUATION,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    ConnectionClosed,
    Frame,
    ProtocolError,
    WebSocketError,
    decode_frame,
    encode_frame,
)
from .handshake import HandshakeError, compute_accept
from .server import WebSocketServer, chat_handler, echo_handler

__version__ = "1.0.0"

__all__ = [
    "WebSocketClient",
    "WebSocketConnection",
    "WebSocketServer",
    "echo_handler",
    "chat_handler",
    "compute_accept",
    "encode_frame",
    "decode_frame",
    "Frame",
    "WebSocketError",
    "ProtocolError",
    "ConnectionClosed",
    "HandshakeError",
    "OP_CONTINUATION",
    "OP_TEXT",
    "OP_BINARY",
    "OP_CLOSE",
    "OP_PING",
    "OP_PONG",
    "CLOSE_NORMAL",
    "CLOSE_GOING_AWAY",
    "CLOSE_PROTOCOL_ERROR",
    "CLOSE_INVALID_PAYLOAD",
    "CLOSE_MESSAGE_TOO_BIG",
    "__version__",
]
