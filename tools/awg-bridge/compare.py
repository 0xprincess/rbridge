"""Run an isolated rbridge A/B trial. No production config or service changes."""

import argparse
import contextlib
import ipaddress
import json
import os
import secrets
import select
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
FRP = Path("/usr/local/lib/rbridge/0.71.0")
HOST = "127.0.0.1"
BLOCK = os.urandom(65536)
SIZE = 16 * 1024 * 1024
PATHS = ("ssh", "awg")


def ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind((HOST, 0))
        return [s.getsockname()[1] for s in sockets]


def read(sock, size):
    while size:
        chunk = sock.recv(min(size, len(BLOCK)))
        if not chunk:
            raise EOFError("short transfer")
        size -= len(chunk)


def send(sock):
    for _ in range(SIZE // len(BLOCK)):
        sock.sendall(BLOCK)


class Backend(socketserver.BaseRequestHandler):
    def handle(self):
        with contextlib.suppress(OSError, EOFError):
            self.serve()

    def serve(self):
        sock = self.request
        sock.settimeout(15)
        while (mode := sock.recv(1)) == b"?":
            sock.sendall(mode)
        if mode == b"u":
            send(sock)
        elif mode == b"d":
            read(sock, SIZE)
            sock.sendall(b"!")


def ping(sock):
    start = time.monotonic()
    sock.sendall(b"?")
    if sock.recv(1) != b"?":
        raise EOFError("ping failed")
    return (time.monotonic() - start) * 1000


def connect(port):
    """Wait for a new forward to bind. Never retry a transfer once connected."""
    deadline = time.monotonic() + 15
    while True:
        try:
            return socket.create_connection((HOST, port), timeout=15)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def measure(port, name, direction):
    with connect(port) as probe, connect(port) as bulk:
        ping(probe)
        idle = [ping(probe) for _ in range(5)]
        loaded = []
        done = threading.Event()

        errors = []

        def sample():
            try:
                while not done.is_set():
                    loaded.append(ping(probe))
                    done.wait(0.025)
            except (OSError, EOFError) as err:
                errors.append(err)

        ping(bulk)  # establish a separate FRP work connection before timing
        thread = threading.Thread(target=sample, daemon=True)
        thread.start()
        start = time.monotonic()
        try:
            if direction == "upload":
                bulk.sendall(b"u")
                read(bulk, SIZE)
            else:
                bulk.sendall(b"d")
                send(bulk)
                read(bulk, 1)
            elapsed = time.monotonic() - start
        finally:
            done.set()
            thread.join(16)
        if errors:
            raise errors[0]
        if not loaded or thread.is_alive():
            raise RuntimeError("no loaded latency data")
        return {
            "path": name,
            "direction": direction,
            "mbps": round(SIZE * 8 / elapsed / 1e6, 2),
            "idle_ms": round(statistics.median(idle), 2),
            "loaded_ms": round(statistics.median(loaded), 2),
            "max_ms": round(max(loaded), 2),
            "probes": len(loaded),
        }


def line(proc, timeout=30):
    if not select.select([proc.stdout], [], [], timeout)[0]:
        raise TimeoutError("timed out waiting for subprocess")
    data = proc.stdout.readline()
    if not data:
        raise RuntimeError("subprocess terminated unexpectedly")
    return data


def write(proc, value):
    proc.stdin.write(json.dumps(value).encode() + b"\n")
    proc.stdin.flush()


def stop(proc):
    if proc.stdin is not None:
        proc.stdin.close()
    if proc.stdout is not None:
        proc.stdout.close()
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def bridge(stack, binary, config):
    proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    stack.callback(stop, proc)
    write(proc, config)
    proc.stdin.close()
    if line(proc).strip() != b"ready":
        raise RuntimeError("bridge failed to start")


def frp(stack, role, name, token, config):
    directory = stack.enter_context(tempfile.TemporaryDirectory())
    path = Path(directory) / (name + ".toml")
    path.write_text(f'''auth.token = "{token}"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
transport.tcpMux = false
log.level = "error"
{config}''')
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    proc = subprocess.Popen([FRP / role, "-c", path], stdout=sys.stderr, env=env)
    stack.callback(stop, proc)
    return proc


def worker():
    config = json.loads(sys.stdin.readline())
    control, ssh, awg = ports(3)
    with contextlib.ExitStack() as stack:
        frp(
            stack,
            "frps",
            "relay",
            config["token"],
            f'''bindAddr = "{HOST}"
bindPort = {control}
proxyBindAddr = "{HOST}"
allowPorts = [{{ single = {ssh} }}, {{ single = {awg} }}]
''',
        )
        bridge(stack, HERE / "awg-bridge", dict(config["bridge"], TCP=control))
        print(json.dumps({"control": control, "ssh": ssh, "awg": awg}), flush=True)
        for request in sys.stdin:
            name, direction = json.loads(request)
            try:
                result = measure({"ssh": ssh, "awg": awg}[name], name, direction)
            except (OSError, EOFError, RuntimeError) as err:
                result = {"path": name, "direction": direction, "error": str(err)}
            print(json.dumps(result), flush=True)


@contextlib.contextmanager
def remote(ssh, binary):
    # Only the executable and script are staged. Peer keys travel over stdin.
    files = [binary.read_bytes(), Path(__file__).read_bytes()]
    setup = f"""set -eu
d=$(mktemp -d /run/rbridge-trial.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT
head -c {len(files[0])} > "$d/awg-bridge"
head -c {len(files[1])} > "$d/compare.py"
chmod 711 "$d"
chmod 755 "$d/awg-bridge"
chmod 644 "$d/compare.py"
systemd-run --quiet --collect --wait --pipe -p DynamicUser=yes -p PrivateTmp=yes \
 -p ProtectHome=yes -p NoNewPrivileges=yes -p RuntimeMaxSec=600 \
 /usr/bin/python3 -u "$d/compare.py" --worker"""
    proc = subprocess.Popen(
        [*ssh, setup], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
    )
    try:
        for payload in files:
            view = memoryview(payload)
            while view:
                view = view[proc.stdin.write(view) :]
        yield proc
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=10)
        finally:
            stop(proc)


def compare(args):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    server, client = [X25519PrivateKey.generate() for _ in range(2)]
    header = secrets.token_hex(32)
    token = secrets.token_hex(32)
    ssh = [
        "ssh",
        "-F",
        "/dev/null",
        "-T",
        "-i",
        args.identity,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={args.known_hosts}",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ExitOnForwardFailure=yes",
    ]
    target = f"root@{args.host}"
    ssh_port, awg_port = ports(2)
    with contextlib.ExitStack() as stack:
        relay = stack.enter_context(remote([*ssh, target], args.binary))
        write(
            relay,
            {
                "token": token,
                "bridge": {
                    "Header": header,
                    "Private": server.private_bytes_raw().hex(),
                    "Peer": client.public_key().public_bytes_raw().hex(),
                    "UDP": args.udp,
                },
            },
        )
        remote_ports = json.loads(line(relay))
        forward = f"{HOST}:{ssh_port}:{HOST}:{remote_ports['control']}"
        baseline = subprocess.Popen([*ssh, "-N", "-L", forward, target])
        stack.callback(stop, baseline)
        bridge(
            stack,
            args.binary,
            {
                "Header": header,
                "Private": client.private_bytes_raw().hex(),
                "Peer": server.public_key().public_bytes_raw().hex(),
                "Endpoint": f"{args.host}:{args.udp}",
                "TCP": awg_port,
            },
        )
        backend = stack.enter_context(
            socketserver.ThreadingTCPServer((HOST, 0), Backend)
        )
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        stack.callback(backend.shutdown)
        with connect(ssh_port):
            pass
        clients = {}
        for name, port in zip(PATHS, (ssh_port, awg_port)):
            clients[name] = frp(
                stack,
                "frpc",
                name,
                token,
                f'''serverAddr = "{HOST}"
serverPort = {port}
transport.protocol = "tcp"
transport.proxyURL = ""
transport.tls.enable = false
loginFailExit = false
[[proxies]]
name = "{name}"
type = "tcp"
localIP = "{HOST}"
localPort = {backend.server_address[1]}
remotePort = {remote_ports[name]}
transport.useEncryption = true
''',
            )
        failed = False
        for i in range(args.rounds):
            if i and args.pause:
                time.sleep(args.pause)
            for direction in ("upload", "download"):
                for name in PATHS if i % 2 == 0 else PATHS[::-1]:
                    if baseline.poll() is not None or clients[name].poll() is not None:
                        raise RuntimeError(f"{name} trial process exited")
                    write(relay, (name, direction))
                    result = json.loads(line(relay, 90))
                    print(json.dumps(dict(round=i + 1, **result)), flush=True)
                    failed |= "error" in result
                    time.sleep(0.7)
        if failed:
            raise SystemExit("one or more measurements failed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("host", type=ipaddress.IPv4Address)
        parser.add_argument("--identity", type=Path, required=True)
        parser.add_argument("--known-hosts", type=Path, required=True)
        parser.add_argument("--binary", type=Path, default=HERE / "build/awg-bridge")
        parser.add_argument("--udp", type=int, default=51886)
        parser.add_argument("--rounds", type=int, choices=range(1, 6), default=3)
        parser.add_argument(
            "--pause", type=int, default=0, help="seconds between rounds"
        )
        args = parser.parse_args()
        if not 0 <= args.pause <= 150 or args.pause * (args.rounds - 1) > 300:
            parser.error("limit pauses to 150 seconds each and 300 seconds overall")
        if not 1024 <= args.udp <= 65535:
            parser.error("select an unused, unprivileged UDP port")
        compare(args)
