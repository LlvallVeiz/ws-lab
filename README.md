# ws_lab

A WebSocket server + client built from scratch on the Python standard
library only (`socket`, `hashlib`, `base64`, `struct`, `threading`) —
no third-party dependencies. It implements the core of
[RFC 6455](https://www.rfc-editor.org/rfc/rfc6455): the HTTP Upgrade
handshake, the frame codec with masking, fragmentation, ping/pong,
and the close handshake with proper status codes.

## Quick start

Self-check (spins up a throwaway server on an ephemeral port and
verifies text/binary/ping/large/fragmented round-trips):

```bash
python3 -m ws_lab echo-test
```

Echo or chat server, then talk to it:

```bash
python3 -m ws_lab serve --port 8765 --mode echo   # or --mode chat
python3 -m ws_lab connect ws://127.0.0.1:8765/ "hello"
```

As a library:

```python
from ws_lab import WebSocketServer, WebSocketClient, echo_handler

with WebSocketServer("127.0.0.1", 0, echo_handler) as server:  # port 0 = OS picks
    with WebSocketClient.connect("127.0.0.1", server.port) as ws:
        ws.send_text("hello")
        print(ws.recv_text())          # -> hello
        ws.ping(b"hb")                 # pong arrives via ws.on_pong
```

Custom handler (one thread per client; `conn.server.broadcast(...)`
reaches every connected client, which is all the chat mode does):

```python
def handler(conn):
    for opcode, payload in conn:       # iterates until the peer closes
        conn.send_message(payload, opcode)
```

## What is implemented (RFC 6455)

### Opening handshake (§4)

Client sends `GET` with `Upgrade: websocket`, `Connection: Upgrade`,
`Sec-WebSocket-Version: 13` and a `Sec-WebSocket-Key` (base64 of 16
random bytes). The server validates all of those (bad handshakes get
HTTP 400) and replies `101 Switching Protocols` with

```
Sec-WebSocket-Accept = base64( SHA-1( key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" ) )
```

The client verifies the accept value matches its key before trusting
the connection. The RFC §1.3 example (`dGhlIHNhbXBsZSBub25jZQ==` →
`s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`) is covered by a unit test.

### Frame format (§5.2)

```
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
```

| Field | Meaning |
|---|---|
| FIN | 1 on the final fragment of a message |
| RSV1–3 | must be 0 (no extensions negotiated), else close 1002 |
| opcode | 0 continuation, 1 text, 2 binary, 8 close, 9 ping, 10 pong |
| MASK | 1 if a 4-byte masking key follows the length |
| Payload len | 0–125 inline; 126 → 16-bit length follows; 127 → 64-bit length follows (minimal encoding enforced) |

### Masking (§5.1, §5.3)

Clients **must** mask every frame with a fresh random 4-byte key
(payload byte *i* XORed with `key[i % 4]`); the server rejects an
unmasked client frame with close **1002**. Servers **must not** mask;
the client likewise rejects a masked server frame with 1002.

### Messages, fragmentation, control frames (§5.4–5.5)

Text/binary messages may be split into fragments (first frame FIN=0,
then continuation frames, last one FIN=1) and are reassembled before
delivery. Control frames (close/ping/pong) must not be fragmented,
carry at most 125 bytes, and may be interleaved between fragments —
a ping arriving mid-message is answered immediately with a pong
carrying the **identical payload**. Complete text messages are
validated as UTF-8 (§5.6); invalid UTF-8 fails the connection with
close **1007**. A configurable maximum message size (default 16 MiB)
fails oversized messages with close **1009**.

### Closing (§7)

Either side may start the close handshake: a close frame with a
2-byte status code plus an optional UTF-8 reason, echoed by the peer
before the TCP connection is torn down. Codes used here:

| Code | Meaning | When |
|---|---|---|
| 1000 | normal closure | `close()` default |
| 1001 | going away | server shutdown |
| 1002 | protocol error | unmasked client frame, masked server frame, RSV bits set, fragmented/oversized control frame, unknown opcode, bad fragmentation |
| 1007 | invalid payload | text message (or close reason) not valid UTF-8 |
| 1009 | message too big | reassembled message over the configured limit |

Reserved codes 1005/1006/1015 are never sent on the wire.

## Project layout

```
ws_lab/
  frames.py      frame codec, validation, fragmentation reassembly
  handshake.py   HTTP Upgrade handshake (both sides)
  connection.py  one established connection: send/recv, ping/pong, close
  server.py      threaded server, broadcast, echo/chat handlers
  client.py      client connect (host/port or ws:// URL)
  cli.py         serve / connect / echo-test commands
tests/           unittest suite (RFC vectors + live localhost tests)
```

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations (honest list)

- **No TLS**: `ws://` only; `wss://` URLs are rejected. Put it behind
  a TLS-terminating proxy if you need encryption.
- **No extensions**: no permessage-deflate compression; RSV bits are
  rejected, as the RFC requires when nothing was negotiated.
- **Subprotocols**: the server simply echoes the first subprotocol
  the client offered; there is no application-level negotiation.
- Thread-per-client blocking IO — fine for learning and small tools,
  not a high-concurrency production server.
- IPv4 only (the listening/client sockets are `AF_INET`).
