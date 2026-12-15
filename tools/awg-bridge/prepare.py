"""Generate one private AmneziaWG peer pair without overwriting existing keys."""

import argparse
import hashlib
import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def generate(binary, output):
    binary = binary.resolve(strict=True)
    if not os.access(binary, os.X_OK):
        raise ValueError("Bridge binary must be executable")
    if any((parent / ".git").exists() for parent in output.resolve().parents):
        raise ValueError("Choose a private destination outside Git")
    data = binary.read_bytes()
    architecture = {62: "x86_64", 183: "aarch64"}.get(
        int.from_bytes(data[18:20], "little")
    )
    if not data.startswith(b"\x7fELF\x02\x01") or architecture is None:
        raise ValueError("Build a Linux amd64 or arm64 binary")
    client, relay = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    values = {
        "binary": str(binary),
        "sha256": hashlib.sha256(data).hexdigest(),
        "architecture": architecture,
        "header": secrets.token_hex(32),
        "client": {
            "Private": client.private_bytes_raw().hex(),
            "Peer": relay.public_key().public_bytes_raw().hex(),
        },
        "relay": {
            "Private": relay.private_bytes_raw().hex(),
            "Peer": client.public_key().public_bytes_raw().hex(),
        },
    }
    with os.fdopen(
        os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
    ) as stream:
        # A single YAML entry that can be appended to the workspace secrets.
        stream.write("frp_awg: " + json.dumps(values) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--binary", type=Path, default=Path(__file__).parent / "build/awg-bridge"
    )
    args = parser.parse_args()
    generate(args.binary, args.output)
