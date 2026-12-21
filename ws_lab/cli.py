"""Command line interface: ``python3 -m ws_lab <command>``.

Commands:
  serve      run an echo or chat server
  connect    send one message to a server and print the reply
  echo-test  self-check: spin up a server on an ephemeral port and
             verify text/binary/ping/large-message round-trips
"""

from __future__ import annotations

import argparse
import os
import sys

from .client import WebSocketClient
from .frames import OP_BINARY, OP_TEXT
from .server import WebSocketServer, chat_handler, echo_handler


def _cmd_serve(args: argparse.Namespace) -> int:
    handler = echo_handler if args.mode == "echo" else chat_handler
    server = WebSocketServer(args.host, args.port, handler)
    print(f"ws_lab {args.mode} server listening on "
          f"ws://{args.host}:{server.port}/  (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        server.shutdown()
    return 0


def _cmd_connect(args: argparse.Namespace) -> int:
    with WebSocketClient.connect_url(args.url) as ws:
        ws.send_text(args.message)
        opcode, payload = ws.recv_message()
        if opcode == OP_TEXT:
            print(payload.decode("utf-8"))
        else:
            print(payload.decode("utf-8", "replace"))
    return 0


def run_echo_test() -> int:
    """Self-check round-trip against a throwaway echo server.

    Prints one ``PASS ...`` line per check; returns 0 only if all pass.
    """
    checks = 0

    def ok(label: str) -> None:
        nonlocal checks
        checks += 1
        print(f"PASS {label}")

    with WebSocketServer("127.0.0.1", 0, echo_handler) as server:
        url = f"ws://127.0.0.1:{server.port}/echo-test"
        with WebSocketClient.connect_url(url) as ws:
            ws.send_text("hello ws_lab")
            assert ws.recv_text() == "hello ws_lab"
            ok("text echo")

            blob = bytes(range(256)) * 4
            ws.send_binary(blob)
            opcode, payload = ws.recv_message()
            assert opcode == OP_BINARY and payload == blob
            ok("binary echo (1024 bytes)")

            pongs: list[bytes] = []
            ws.on_pong = pongs.append
            ws.ping(b"ping-payload")
            ws.send_text("sync")  # pong is processed before this reply
            assert ws.recv_text() == "sync"
            assert pongs == [b"ping-payload"], pongs
            ok("ping -> pong with identical payload")

            large = os.urandom(100 * 1024)
            ws.send_binary(large)
            opcode, payload = ws.recv_message()
            assert opcode == OP_BINARY and payload == large
            ok("large message echo (100 KiB)")

            ws.send_text("fragmented message", fragment_size=3)
            assert ws.recv_text() == "fragmented message"
            ok("fragmented message reassembly")
    print(f"echo-test: all {checks} checks passed")
    return 0


def _cmd_echo_test(_args: argparse.Namespace) -> int:
    return run_echo_test()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ws_lab",
        description="WebSocket (RFC 6455) server + client, stdlib only.")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run an echo or chat server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--mode", choices=["echo", "chat"], default="echo")
    serve.set_defaults(func=_cmd_serve)

    connect = sub.add_parser("connect", help="send a message, print the reply")
    connect.add_argument("url", help="ws://host[:port][/path]")
    connect.add_argument("message")
    connect.set_defaults(func=_cmd_connect)

    echo_test = sub.add_parser("echo-test", help="run the self-check round-trip")
    echo_test.set_defaults(func=_cmd_echo_test)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
