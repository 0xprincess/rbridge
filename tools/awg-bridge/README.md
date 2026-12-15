# AmneziaWG transport for rbridge

The optional benchmark compares two independent FRP clients against a temporary FRP
server on the same relay. One uses a dedicated OpenSSH local forward. The other
uses [AmneziaWG 3.1](https://github.com/amnezia-vpn/amneziawg-go) with an
in-process TCP/IP stack. Both stay connected while bulk transfers alternate.
The production SSH tunnel, FRP configuration, published services, system proxy
and host routes stay unchanged.

## Build and test

Use Linux with the same CPU architecture on both hosts. The controller needs
Go 1.26, Python 3.11+ with cryptography 40 or newer, and OpenSSH. From this
directory run

```sh
mkdir -p build
CGO_ENABLED=0 go build -buildvcs=false -trimpath -o build/awg-bridge .
python3 -m unittest -v
```

The tests use two local peers, concurrent TCP streams, half-closes and a byte
comparison. No remote login is needed for these tests.

## Deploy

Use this checkout's Ansible playbook or reinstall the CLI from this revision.
This mode supports one Linux client and one Linux relay with the same CPU
architecture. Use the relay IPv4 address in `frp_server_address`. Keep your
administrative SSH access and the pinned SSH transport keys for rollback.
The UDP port must be reachable directly. Test the path before switching.
A normal apply stops the previous transport and may interrupt existing sessions.

With `PRIVATE` set to the absolute path of your existing private workspace,
run these commands once from this directory. The generator refuses to replace
an existing key file. Keep the binary at its recorded path on the controller.

```sh
umask 077
install -m 700 build/awg-bridge "$PRIVATE/awg-bridge"
python3 prepare.py --binary "$PRIVATE/awg-bridge" "$PRIVATE/awg.yml" &&
  cat "$PRIVATE/awg.yml" >> "$PRIVATE/secrets.yml"
```

Set the following in `services.yml`. Keep `frp_services` and the existing
TCP and HTTP settings unchanged. The ports below are independent of any
public SSH login port.

```yaml
frp_transport: amneziawg
frp_awg_port: 51886
```

Run the usual [plan and apply](../../docs/deployment.md) against both hosts.
The roles verify the executable's SHA-256 before deployment. Both hosts run
`rbridge-awg.service` under the unprivileged service account. The origin runs
`rbridge-awg-client.service` with `/etc/rbridge/frpc-awg.toml`. Systemd reads
the root-only peer settings from `/etc/rbridge/awg.json`. The bridge never
creates a host network interface or changes system routing.

To roll back, set `frp_transport: ssh` and reapply to both hosts. This stops
the UDP listener and returns to the pinned SSH forward. Private files remain
available for a future switch. To rotate credentials, prepare a new pair
and replace the single `frp_awg` entry in the private secrets file. To upgrade
only the executable, verify its provenance and update `binary`, `architecture`
and `sha256` while retaining the existing keys. Reapply both hosts together.

## Compare against a relay

Run this before deployment or select a different free UDP port with `--udp`.
The trial uses the installed rbridge binaries in
`/usr/local/lib/rbridge/0.71.0` on both hosts. It requires a pinned relay
host key, root SSH access with local forwarding enabled, Python 3 and systemd
on the relay. The relay must accept inbound UDP on the selected unused port.
The script does not add firewall rules.

```sh
python3 compare.py "$RELAY_IPV4" --identity "$ADMIN_KEY" \
  --known-hosts "$KNOWN_HOSTS" --udp 51886 --rounds 5 --pause 5
```

Each round transfers 16 MiB in each direction per transport (64 MiB total).
The tool prints JSON lines. Upload means workstation to relay. Download means
relay to workstation. Each measurement uses an established data stream and
a separate echo stream. The idle value is the median of five echo times.
The loaded value is the median during the transfer. Max is the largest
observed echo time during that transfer. Rates include a request or final
acknowledgment. An error produces a failed measurement and nonzero exit.
Compare multiple fresh connections because network conditions vary.

## Isolation and cleanup

The helper accepts a single JSON configuration on stdin. The two peers have
fresh X25519 keys, a shared header protection key, and one allowed peer address
each. The client exposes one loopback TCP listener. The relay forwards only
to its local trial FRP control port. The tunnel addresses exist only inside
the two processes. The startup packet settings use the [Amnezia client
defaults](https://github.com/amnezia-vpn/amnezia-client/blob/dev/client/core/utils/constants/protocolConstants.h).

The administrator SSH connection stages the helper and script under a random
directory in `/run`. A temporary systemd unit runs the test with a dynamic
unprivileged user, a private temporary directory and a ten-minute lifetime.
Only the encrypted UDP endpoint listens externally. FRP control, benchmark
and service TCP sockets stay on loopback. FRP uses a fresh token, no TCP
multiplexing, and per-service encryption on both paths. The test removes
its temporary files and processes on normal exit. No automatic cutover occurs.
