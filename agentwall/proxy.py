"""stdio relay: the agent talks to AgentWall, AgentWall talks to the real MCP server.

MCP over stdio sends one JSON-RPC message per line. Lines that are not JSON
are passed through untouched.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import TextIO

from .inspector import Inspector


class StdioProxy:
    def __init__(self, inspector: Inspector, command: list[str],
                 client_in: TextIO | None = None, client_out: TextIO | None = None):
        self.inspector = inspector
        self.command = command
        self.client_in = client_in or sys.stdin
        self.client_out = client_out or sys.stdout
        self._out_lock = threading.Lock()

    def _send_client(self, line: str) -> None:
        with self._out_lock:
            self.client_out.write(line + "\n")
            self.client_out.flush()

    def run(self) -> int:
        child = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

        def server_to_client() -> None:
            assert child.stdout is not None
            for raw in child.stdout:
                line = raw.rstrip("\r\n")
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    self._send_client(line)
                    continue
                if isinstance(msg, dict):
                    msg = self.inspector.from_server(msg)
                self._send_client(json.dumps(msg, ensure_ascii=False))

        reader = threading.Thread(target=server_to_client, daemon=True)
        reader.start()

        assert child.stdin is not None
        try:
            for raw in self.client_in:
                line = raw.rstrip("\r\n")
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    child.stdin.write(line + "\n")
                    child.stdin.flush()
                    continue
                forward, reply = (msg, None)
                if isinstance(msg, dict):
                    forward, reply = self.inspector.from_client(msg)
                if reply is not None:
                    self._send_client(json.dumps(reply, ensure_ascii=False))
                if forward is not None:
                    child.stdin.write(json.dumps(forward, ensure_ascii=False) + "\n")
                    child.stdin.flush()
        except (BrokenPipeError, KeyboardInterrupt):
            pass
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass
            code = child.wait()
            reader.join(timeout=2)
        return code
