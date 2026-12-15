"""Loopback smoke tests for the compiled helper. No SSH or external host needed."""

import contextlib
import json
import os
import socket
import socketserver
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from compare import HERE, HOST, bridge, ports
from prepare import generate

BINARY = HERE / "build/awg-bridge"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        data = bytearray()
        while chunk := self.request.recv(65536):
            data.extend(chunk)
        self.request.sendall(data)


class BridgeTest(unittest.TestCase):
    def test_bad_config(self):
        result = subprocess.run(
            [BINARY], check=False, input=b"{}", capture_output=True, timeout=5
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"ready", result.stdout)

    def test_concurrent_half_closes(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((HOST, 0))
            udp_port = udp.getsockname()[1]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "peers.yml"
            generate(BINARY, output)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                generate(BINARY, output)
            peers = json.loads(output.read_text().removeprefix("frp_awg: "))
        with contextlib.ExitStack() as stack:
            echo = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Echo))
            threading.Thread(target=echo.serve_forever, daemon=True).start()
            stack.callback(echo.shutdown)
            port = ports(1)[0]
            bridge(
                stack,
                BINARY,
                {
                    **peers["relay"],
                    "Header": peers["header"],
                    "UDP": udp_port,
                    "TCP": echo.server_address[1],
                },
            )
            bridge(
                stack,
                BINARY,
                {
                    **peers["client"],
                    "Header": peers["header"],
                    "TCP": port,
                    "Endpoint": f"{HOST}:{udp_port}",
                },
            )
            streams = [
                stack.enter_context(socket.create_connection((HOST, port), timeout=10))
                for _ in range(2)
            ]
            payloads = [os.urandom(256 * 1024), os.urandom(70001)]
            for stream, payload in zip(streams, payloads):
                stream.sendall(payload)
                stream.shutdown(socket.SHUT_WR)
            for stream, payload in zip(streams, payloads):
                with stream.makefile("rb") as reply:
                    self.assertEqual(reply.read(), payload)
