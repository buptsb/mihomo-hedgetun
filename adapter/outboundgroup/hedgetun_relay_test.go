package outboundgroup

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type liveRelay struct {
	testRelay
	onDial func(context.Context) error
}

func (r liveRelay) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	if r.onDial != nil {
		if err := r.onDial(ctx); err != nil {
			return nil, err
		}
	}
	c, p := net.Pipe()
	p.Close()
	return outbound.NewConn(c, r), nil
}

func refreshedRelays(t *testing.T, a, b liveRelay) (*testSubscription, [2]func(context.Context, string) (net.Conn, error)) {
	t.Helper()
	sub := &testSubscription{version: 1, proxies: []C.Proxy{a, b}}
	s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{sub}})}
	members := s.members()
	if len(members) != 2 {
		t.Fatalf("got %d relays", len(members))
	}
	return sub, [2]func(context.Context, string) (net.Conn, error){s.dialer(members[0]), s.dialer(members[1])}
}

func TestHedgeTunRefreshCollision(t *testing.T) {
	for _, alias := range []string{"127.0.0.1:101", "[::ffff:127.0.0.1]:101"} {
		t.Run(alias, func(t *testing.T) {
			a := liveRelay{testRelay: testRelay{provider: "a", addr: "127.0.0.1:101"}}
			b := liveRelay{testRelay: testRelay{provider: "b", addr: "127.0.0.1:102"}}
			sub, dial := refreshedRelays(t, a, b)
			open := func(i int) net.Conn {
				t.Helper()
				c, err := dial[i](t.Context(), "127.0.0.1:443")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			blocked := func() {
				t.Helper()
				if c, err := dial[1](t.Context(), "127.0.0.1:443"); err == nil {
					c.Close()
					t.Fatal("relays reached the same endpoint")
				}
			}
			primary, fork := open(0), open(0)
			// A refresh cannot move an already open sibling to a new address.
			a.addr, b.addr = "abc.example:103", alias
			sub.proxies = []C.Proxy{b, a}
			sub.version++
			newer := open(0)
			blocked()
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() { primary.Close() })
			}
			wg.Wait()
			blocked()
			fork.Close()
			open(1)
			b.addr = "ABC.example:103"
			sub.proxies = []C.Proxy{a, b}
			sub.version++
			blocked()
			newer.Close()
			open(1)
		})
	}
}

func TestHedgeTunRefreshWhileDialing(t *testing.T) {
	entered := make(chan struct{})
	a := liveRelay{testRelay: testRelay{provider: "a", addr: "127.0.0.1:101"}, onDial: func(ctx context.Context) error { close(entered); <-ctx.Done(); return ctx.Err() }}
	b := liveRelay{testRelay: testRelay{provider: "b", addr: "127.0.0.1:102"}}
	sub, dial := refreshedRelays(t, a, b)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := dial[0](ctx, "127.0.0.1:443"); result <- err }()
	<-entered
	b.addr = a.addr
	sub.proxies = []C.Proxy{a, b}
	sub.version++
	if c, err := dial[1](t.Context(), "127.0.0.1:443"); err == nil {
		c.Close()
		t.Error("redial overlapped an in-flight dial")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	c, err := dial[1](t.Context(), "127.0.0.1:443")
	if err != nil {
		t.Fatalf("failed dial retained address: %v", err)
	}
	c.Close()
}

func TestHedgeTunRefreshRace(t *testing.T) {
	a := liveRelay{testRelay: testRelay{provider: "a", addr: "127.0.0.1:101"}}
	b := liveRelay{testRelay: testRelay{provider: "b", addr: "127.0.0.1:102"}}
	sub, dial := refreshedRelays(t, a, b)
	a.addr = "127.0.0.1:103"
	b.addr = a.addr
	sub.proxies = []C.Proxy{a, b}
	sub.version++
	var conns [32]net.Conn
	var wg sync.WaitGroup
	for i := range conns {
		wg.Go(func() { conns[i], _ = dial[i%2](t.Context(), "127.0.0.1:443") })
	}
	wg.Wait()
	var n [2]int
	for i, c := range conns {
		if c != nil {
			n[i%2]++
			c.Close()
		}
	}
	if n != [2]int{16, 0} && n != [2]int{0, 16} {
		t.Fatalf("open siblings per relay: %v", n)
	}
}
