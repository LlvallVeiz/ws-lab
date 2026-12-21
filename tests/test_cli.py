"""CLI smoke tests."""

import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class CliTest(unittest.TestCase):
    def test_echo_test_subcommand(self):
        result = subprocess.run(
            [sys.executable, "-m", "ws_lab", "echo-test"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS text echo", result.stdout)
        self.assertIn("PASS ping -> pong", result.stdout)
        self.assertIn("all 5 checks passed", result.stdout)

    def test_wss_url_rejected(self):
        from ws_lab import WebSocketClient
        with self.assertRaises(ValueError):
            WebSocketClient.connect_url("wss://127.0.0.1:8765/")


if __name__ == "__main__":
    unittest.main()
