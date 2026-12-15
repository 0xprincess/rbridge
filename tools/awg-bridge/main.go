// awg-bridge forwards a single loopback TCP port over a two-peer AmneziaWG
// network. Both tunnel addresses live exclusively inside the process.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

type config struct {
	Private  string
	Header   string
	Peer     string
	TCP      uint16 // client listener or relay destination on loopback
	UDP      uint16 // relay listener
	Endpoint string // client only
}

func (c config) settings() (netip.Addr, string, error) {
	for _, key := range []string{c.Private, c.Peer, c.Header} {
		if raw, err := hex.DecodeString(key); err != nil || len(raw) != 32 || [32]byte(raw) == ([32]byte{}) {
			return netip.Addr{}, "", fmt.Errorf("expected nonzero 32-byte hex keys")
		}
	}
	if c.TCP == 0 || (c.Endpoint == "") == (c.UDP == 0) {
		return netip.Addr{}, "", fmt.Errorf("specify TCP and exactly one of UDP or Endpoint")
	}
	local, remote := "192.0.2.1", "192.0.2.2"
	options := fmt.Sprintf("listen_port=%d\n", c.UDP)
	peerOptions := ""
	if c.Endpoint != "" {
		dest, err := netip.ParseAddrPort(c.Endpoint)
		if err != nil || dest.Port() == 0 {
			return netip.Addr{}, "", fmt.Errorf("invalid relay IP:port")
		}
		local, remote = remote, local
		// Use the Amnezia client defaults for Jc, Jmin, Jmax and I1.
		options = "jc=3\njmin=10\njmax=30\ni1=<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>\n"
		peerOptions = fmt.Sprintf("endpoint=%s\npersistent_keepalive_interval=25\n", dest)
	}
	// The profile is shared by the two peers. Leave room for UDP and AWG overhead.
	const profile = `s1=12
s2=12
s3=12
s4=12
h1=100000-999999
h2=1000000-9999999
h3=10000000-99999999
h4=100000000-999999999
random_trailers=true
content_padding_addition=10-100
`
	return netip.MustParseAddr(local), fmt.Sprintf("private_key=%s\n%s%sheader_protection_key=%s\npublic_key=%s\nallowed_ip=%s/32\n%s", c.Private, options, profile, c.Header, c.Peer, remote, peerOptions), nil
}

type dialer func(context.Context) (net.Conn, error)

func forward(src net.Conn, dial dialer) {
	defer src.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	dst, err := dial(ctx)
	cancel()
	if err != nil {
		log.Print("forward: ", err)
		return
	}
	defer dst.Close()
	done := make(chan struct{}, 2)
	copyStream := func(to, from net.Conn) {
		_, err := io.Copy(to, from)
		if half, ok := to.(interface{ CloseWrite() error }); ok && err == nil {
			half.CloseWrite()
		} else {
			to.Close()
		}
		done <- struct{}{}
	}
	go copyStream(dst, src)
	go copyStream(src, dst)
	<-done
	<-done
}

func run(c config) error {
	local, settings, err := c.settings()
	if err != nil {
		return err
	}
	tun, network, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, 1280)
	if err != nil {
		return err
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "awg: "))
	defer dev.Close()
	if err := dev.IpcSet(settings); err != nil {
		return fmt.Errorf("AmneziaWG configuration rejected")
	}
	if err := dev.Up(); err != nil {
		return err
	}
	loopback := fmt.Sprintf("127.0.0.1:%d", c.TCP)
	addr := netip.MustParseAddrPort("192.0.2.1:7100")
	var listener net.Listener
	var dial dialer
	if c.Endpoint != "" {
		listener, err = net.Listen("tcp4", loopback)
		dial = func(ctx context.Context) (net.Conn, error) { return network.DialContextTCPAddrPort(ctx, addr) }
	} else {
		listener, err = network.ListenTCPAddrPort(addr)
		dial = func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp4", loopback) }
	}
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println("ready")
	for {
		stream, err := listener.Accept()
		if err != nil {
			return err
		}
		go forward(stream, dial)
	}
}

func main() {
	var c config
	decoder := json.NewDecoder(os.Stdin)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		log.Fatal("invalid configuration on stdin")
	}
	if err := run(c); err != nil {
		log.Fatal(err)
	}
}
