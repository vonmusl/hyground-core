package wg

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	wgnetstack "golang.zx2c4.com/wireguard/tun/netstack"
)

// errWrongEndpoint is returned when Send receives an endpoint this bind did not
// create.
var errWrongEndpoint = errors.New("wg: endpoint is not a netstack endpoint")

// packetConn is the subset of *gonet.UDPConn the bind needs.
type packetConn interface {
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, addr net.Addr) (int, error)
	LocalAddr() net.Addr
	Close() error
}

// netstackBind is a wireguard-go conn.Bind whose UDP sockets live on a
// userspace netstack bound to the node's Yggdrasil address, rather than on
// kernel sockets. This is what tunnels WireGuard's UDP datagrams over
// Yggdrasil. It handles a single peer, which is all hyground needs.
type netstackBind struct {
	net   *wgnetstack.Net
	local netip.Addr

	mu     sync.Mutex
	conn   packetConn
	closed bool
}

// NewBind returns a conn.Bind that sends and receives on net at the node's
// Yggdrasil address local.
func NewBind(net *wgnetstack.Net, local netip.Addr) conn.Bind {
	return &netstackBind{net: net, local: local}
}

func (b *netstackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, errors.New("wg: bind already open")
	}

	c, err := b.net.ListenUDPAddrPort(netip.AddrPortFrom(b.local, port))
	if err != nil {
		return nil, 0, err
	}
	b.conn = c
	b.closed = false

	actual := uint16(c.LocalAddr().(*net.UDPAddr).Port)

	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, err := c.ReadFrom(packets[0])
		if err != nil {
			if b.isClosed() {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		sizes[0] = n
		eps[0] = &netstackEndpoint{dst: addr.(*net.UDPAddr).AddrPort()}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, actual, nil
}

func (b *netstackBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	ne, ok := ep.(*netstackEndpoint)
	if !ok {
		return errWrongEndpoint
	}
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}

	dst := net.UDPAddrFromAddrPort(ne.dst)
	for _, buf := range bufs {
		if _, err := c.WriteTo(buf, dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *netstackBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &netstackEndpoint{dst: ap}, nil
}

func (b *netstackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if b.conn != nil {
		err := b.conn.Close()
		b.conn = nil
		return err
	}
	return nil
}

func (b *netstackBind) SetMark(uint32) error { return nil }
func (b *netstackBind) BatchSize() int       { return 1 }

func (b *netstackBind) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// netstackEndpoint is a conn.Endpoint identified by its destination Yggdrasil
// UDP address.
type netstackEndpoint struct {
	dst netip.AddrPort
	src netip.Addr
}

func (e *netstackEndpoint) ClearSrc() { e.src = netip.Addr{} }

func (e *netstackEndpoint) SrcToString() string {
	if !e.src.IsValid() {
		return ""
	}
	return e.src.String()
}

func (e *netstackEndpoint) DstToString() string { return e.dst.String() }

func (e *netstackEndpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}

func (e *netstackEndpoint) DstIP() netip.Addr { return e.dst.Addr() }
func (e *netstackEndpoint) SrcIP() netip.Addr { return e.src }
