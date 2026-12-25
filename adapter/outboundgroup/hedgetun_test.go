package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/common/yaml"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

// fakeProvider stands in for a subscription provider at a point of its
// life: what feeds it, and how many loads it has completed.
type fakeProvider struct {
	vehicle P.VehicleType
	version uint32
}

func (f fakeProvider) VehicleType() P.VehicleType { return f.vehicle }
func (f fakeProvider) Version() uint32            { return f.version }

// TestProvidersReady covers the D63 gate: the tunnel must not fix its
// member list while a used subscription is still on its first load.
func TestProvidersReady(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   []fakeProvider
		want bool
	}{
		{"none used", nil, true},
		{"inline already populated", []fakeProvider{{P.Inline, 0}}, true},
		{"file still loading", []fakeProvider{{P.Inline, 0}, {P.File, 0}}, false},
		{"one still loading", []fakeProvider{{P.HTTP, 0}}, false},
		{"one loaded", []fakeProvider{{P.HTTP, 1}}, true},
		{"second still loading", []fakeProvider{{P.HTTP, 1}, {P.HTTP, 0}}, false},
		{"both loaded", []fakeProvider{{P.HTTP, 2}, {P.HTTP, 1}}, true},
		{"compatible never loads", []fakeProvider{{P.Compatible, 0}, {P.HTTP, 1}}, true},
	} {
		if got := providersReady(tt.in); got != tt.want {
			t.Errorf("%s: providersReady = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestRelayIPsOverSubscription resolves a real subscription the way the
// group does and prints the machines behind its relays: a subscription
// usually gives many names to one box, and those are not separate paths —
// hedgeconn.Start dials the first of them (D60). Opt in with a Clash YAML
// in HEDGETUN_SUB, and the group's filter in HEDGETUN_SUB_FILTER:
//
//	HEDGETUN_SUB=$HOME/.config/mihomo-hedgetun/shutiao.yaml \
//	HEDGETUN_SUB_FILTER='香港|新加坡' \
//	    go test -v -run RelayIPs ./adapter/outboundgroup/
func TestRelayIPsOverSubscription(t *testing.T) {
	path := os.Getenv("HEDGETUN_SUB")
	if path == "" {
		t.Skip("set HEDGETUN_SUB to a Clash YAML to resolve a real subscription")
	}
	buf, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Proxies []struct {
			Name   string `yaml:"name"`
			Server string `yaml:"server"`
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(buf, &raw); err != nil {
		t.Fatal(err)
	}
	filter := os.Getenv("HEDGETUN_SUB_FILTER")
	if filter == "" {
		filter = "."
	}
	incl := regexp.MustCompile(filter)

	// group[ip] are the relay names that resolved to that address; a name
	// with several addresses joins the group of the first one it shares.
	group := map[string][]string{}
	home := map[string]string{} // ip -> the group it belongs to
	relays, unresolved := 0, 0
	for _, p := range raw.Proxies {
		if p.Server == "" || !incl.MatchString(p.Name) {
			continue
		}
		relays++
		ips, err := relayIPs(context.Background(), p.Server)
		if err != nil || len(ips) == 0 {
			unresolved++
			t.Logf("unresolved, kept as its own relay: %s (%s): %v", p.Name, p.Server, err)
			continue
		}
		key := ""
		for _, ip := range ips {
			if k, ok := home[ip.String()]; ok {
				key = k
				break
			}
		}
		if key == "" {
			key = ips[0].String()
		}
		for _, ip := range ips {
			home[ip.String()] = key
		}
		group[key] = append(group[key], p.Name)
	}

	keys := make([]string, 0, len(group))
	for k := range group {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(group[keys[i]]) > len(group[keys[j]]) })
	for _, k := range keys {
		t.Logf("%-18s x%d  %v", k, len(group[k]), group[k])
	}
	t.Logf("%d relays matched, %d machines behind them, %d unresolved",
		relays, len(group), unresolved)
	if relays > 0 && len(group) == 0 {
		t.Fatal("nothing resolved: is DNS reachable from here?")
	}
}

type loadingProvider struct {
	P.ProxyProvider
	reads int
}

func (p *loadingProvider) VehicleType() P.VehicleType { return P.File }
func (p *loadingProvider) Version() uint32            { return 0 }
func (p *loadingProvider) Proxies() []C.Proxy         { p.reads++; return nil }

func TestHedgeTunWaitsBeforeSnapshot(t *testing.T) {
	pd := &loadingProvider{}
	providers := []P.ProxyProvider{pd}
	s := &hedgeTunState{ctx: context.Background(), created: time.Now(), providers: providers,
		gb: NewGroupBase(GroupBaseOption{Providers: providers})}
	if _, err := s.start(); err == nil || pd.reads != 0 {
		t.Fatalf("loading provider read %d times, start error %v", pd.reads, err)
	}
}

type testRelay struct {
	C.Proxy
	provider, addr string
}

func (p testRelay) Name() string           { return "HK" }
func (p testRelay) Addr() string           { return p.addr }
func (p testRelay) Type() C.AdapterType    { return C.Socks5 }
func (p testRelay) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{ProviderName: p.provider} }
func (p testRelay) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, errors.New(p.addr)
}

type testSubscription struct {
	P.ProxyProvider
	version uint32
	proxies []C.Proxy
}

func (p *testSubscription) Version() uint32            { return p.version }
func (p *testSubscription) Proxies() []C.Proxy         { return p.proxies }
func (p *testSubscription) VehicleType() P.VehicleType { return P.HTTP }

func TestHedgeTunProviderIdentity(t *testing.T) {
	for _, filter := range []string{"", "HK", "HK`K"} {
		a := &testSubscription{version: 1, proxies: []C.Proxy{testRelay{provider: "a", addr: "127.0.0.1:1"}}}
		b := &testSubscription{version: 1, proxies: []C.Proxy{testRelay{provider: "b", addr: "127.0.0.1:2"}}}
		s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{a, b}, Filter: filter})}
		ms := s.members()
		if len(ms) != 2 {
			t.Fatalf("filter %q: members %v", filter, ms)
		}
		dial := s.dialer(ms[1])
		check := func(want string) {
			t.Helper()
			if _, err := dial(context.Background(), "127.0.0.1:443"); err == nil || err.Error() != want {
				t.Fatalf("filter %q: dial %v, want %s", filter, err, want)
			}
		}
		check("127.0.0.1:2")
		b.proxies = []C.Proxy{testRelay{provider: "b", addr: "127.0.0.1:3"}}
		b.version++
		check("127.0.0.1:3")
		b.proxies = nil
		b.version++
		check(`HK from provider "b" is no longer a member`)
	}
}

func TestHedgeTunWarmUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pd := &loadingProvider{}
		h, err := NewHedgeTun(GroupCommonOption{Name: "test"}, map[string]any{"server": "127.0.0.1:443", "psk": strings.Repeat("ab", 16)}, nil, []P.ProxyProvider{pd})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		time.Sleep(time.Second)
		synctest.Wait()
		if !h.state.created.IsZero() {
			t.Fatal("constructor started a tunnel")
		}
		h.WarmUp()
		h.WarmUp()
		synctest.Wait()
		if h.state.created.IsZero() || pd.reads != 0 {
			t.Fatal("warm-up did not wait for provider")
		}
	})
}

func TestHedgeTunKeepsCandidatesUntilResolution(t *testing.T) {
	pd := &testSubscription{version: 1}
	for i := 0; i < 256; i++ {
		pd.proxies = append(pd.proxies, testRelay{provider: "a", addr: fmt.Sprintf("alias-%03d:443", i)})
	}
	s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{pd}})}
	if got := len(s.members()); got != 256 {
		t.Fatalf("passed %d candidates to deduplication", got)
	}
}

func TestHedgeTunDialDeadlineDuringLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pd := &testSubscription{version: 1, proxies: []C.Proxy{testRelay{provider: "a", addr: "relay.invalid:443"}}}
		h, err := NewHedgeTun(GroupCommonOption{Name: "test"}, map[string]any{"server": "127.0.0.1:443", "psk": strings.Repeat("ab", 16)}, nil, []P.ProxyProvider{pd})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		calls := 0
		h.state.cfg.SetLookup(func(ctx context.Context, host string) ([]net.IP, error) {
			calls++
			<-ctx.Done()
			return nil, ctx.Err()
		})
		h.WarmUp()
		synctest.Wait()
		if calls != 1 {
			t.Fatalf("warm-up lookups: %d", calls)
		}
		for range 2 {
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			_, err := h.DialContext(ctx, &C.Metadata{})
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 20*time.Millisecond {
				t.Fatalf("dial returned %v after %v", err, time.Since(start))
			}
		}
		if calls != 1 {
			t.Fatalf("dial started %d lookups", calls)
		}
		if paths := h.state.dialed(); len(paths) != 0 {
			t.Fatalf("published before startup: %v", paths)
		}
		h.Close()
		if _, err := h.state.start(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("start after close: %v", err)
		}
	})
}

// A provider can publish colliding display names for distinct endpoints.
// The old redial lookup sent both paths down the first proxy.
func TestHedgeTunRepeatedProviderNames(t *testing.T) {
	for _, filter := range []string{"", "HK", "HK`K"} {
		a := testRelay{provider: "a", addr: "127.0.0.1:101"}
		b := testRelay{provider: "a", addr: "127.0.0.1:102"}
		other := testRelay{provider: "b", addr: "127.0.0.1:103"}
		pd := &testSubscription{version: 1, proxies: []C.Proxy{a, b}}
		pd2 := &testSubscription{version: 1, proxies: []C.Proxy{other}}
		s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{pd, pd2}, Filter: filter})}
		got := s.members()
		if len(got) != 3 {
			t.Errorf("%q: got %d members, want 3", filter, len(got))
			continue
		}
		dials := make([]func(context.Context, string) (net.Conn, error), len(got))
		for i := range got {
			dials[i] = s.dialer(got[i])
		}
		check := func(i int, addr string) {
			t.Helper()
			_, err := dials[i](context.Background(), "127.0.0.1:443")
			if err == nil || err.Error() != addr {
				t.Errorf("%q: member %d got %v, want %s", filter, i, err, addr)
			}
		}
		check(0, a.addr)
		check(1, b.addr)
		check(2, other.addr)
		pd.proxies = []C.Proxy{b, a}
		pd.version++
		check(0, a.addr)
		check(1, b.addr)
		pd.proxies = []C.Proxy{b}
		pd.version++
		check(0, `HK from provider "a" is no longer a member`)
		check(1, b.addr)
		pd.proxies = nil
		pd2.proxies = nil
		pd.version++
		pd2.version++
		check(2, `HK from provider "b" is no longer a member`)
		if got := s.members(); len(got) != 0 {
			t.Errorf("empty group produced %v", got)
		}
	}
}

func TestHedgeTunProviderBecomesAmbiguous(t *testing.T) {
	a := testRelay{provider: "a", addr: "127.0.0.1:101"}
	b := testRelay{provider: "a", addr: "127.0.0.1:102"}
	pd := &testSubscription{version: 1, proxies: []C.Proxy{a}}
	s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{pd}})}
	dial := s.dialer(s.members()[0])
	pd.proxies = []C.Proxy{b, a}
	pd.version++
	if _, err := dial(context.Background(), "127.0.0.1:443"); err == nil || err.Error() != a.addr {
		t.Fatalf("dial changed to a namesake: %v", err)
	}
}

func TestHedgeTunFilterIdentities(t *testing.T) {
	a := testRelay{provider: "a", addr: "127.0.0.1:101"}
	b := testRelay{provider: "a", addr: "127.0.0.1:102"}
	other := testRelay{provider: "b", addr: "127.0.0.1:103"}
	pd := &testSubscription{version: 1, proxies: []C.Proxy{a, b, a}}
	pd2 := &testSubscription{version: 1, proxies: []C.Proxy{other}}
	for typ, want := range map[C.AdapterType]int{C.HedgeTun: 3, C.Selector: 1} {
		gb := NewGroupBase(GroupBaseOption{Type: typ, Providers: []P.ProxyProvider{pd, pd2}, Filter: "HK`K"})
		ps := gb.GetProxies(false)
		if len(ps) != want || ps[0].Addr() != a.addr {
			t.Errorf("%v returned %v, want %d starting with %s", typ, ps, want, a.addr)
		}
	}
}

type relayList struct {
	version uint32
	proxies []C.Proxy
}
type concurrentSubscription struct {
	P.ProxyProvider
	current atomic.Pointer[relayList]
}

func (p *concurrentSubscription) Version() uint32    { return p.current.Load().version }
func (p *concurrentSubscription) Proxies() []C.Proxy { return p.current.Load().proxies }

func TestHedgeTunConcurrentRedial(t *testing.T) {
	a := testRelay{provider: "a", addr: "127.0.0.1:101"}
	b := testRelay{provider: "a", addr: "127.0.0.1:102"}
	pd := new(concurrentSubscription)
	pd.current.Store(&relayList{1, []C.Proxy{a, b}})
	s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{pd}})}
	dial := s.dialer(s.members()[1])
	check := func(want string) bool {
		_, err := dial(context.Background(), "127.0.0.1:443")
		if err == nil || err.Error() != want {
			t.Errorf("got %v, want %s", err, want)
			return false
		}
		return true
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			<-start
			for range 250 {
				if !check(b.addr) {
					return
				}
			}
		})
	}
	close(start)
	for i := range 250 {
		ps := []C.Proxy{a, b}
		if i%2 == 0 {
			ps = []C.Proxy{b, a}
		}
		pd.current.Store(&relayList{uint32(i + 2), ps})
	}
	wg.Wait()
	for i, ps := range [][]C.Proxy{{a}, nil, {a}, {b}, {b, a}} {
		pd.current.Store(&relayList{uint32(i + 252), ps})
		want := b.addr
		if i < 3 {
			want = `HK from provider "a" is no longer a member`
		}
		for range 2 {
			check(want)
		}
	}
}

type countingRelay struct {
	testRelay
	reads int
}

func (p *countingRelay) Name() string { p.reads++; return "HK" }

func TestHedgeTunReusesRedialPosition(t *testing.T) {
	a := &countingRelay{testRelay: testRelay{provider: "a", addr: "127.0.0.1:101"}}
	b := testRelay{provider: "a", addr: "127.0.0.1:102"}
	pd := &testSubscription{version: 1, proxies: []C.Proxy{a, b}}
	s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{pd}})}
	dial := s.dialer(s.members()[1])
	a.reads = 0
	for i, ps := range [][]C.Proxy{{a, b}, {b, a}, {a}, {a, b}} {
		pd.proxies = ps
		pd.version++
		want := b.addr
		if i == 2 {
			want = `HK from provider "a" is no longer a member`
		}
		for range 4 {
			if _, err := dial(context.Background(), "127.0.0.1:443"); err == nil || err.Error() != want {
				t.Fatalf("generation %d got %v, want %q", i, err, want)
			}
		}
		if a.reads > 1 {
			t.Errorf("scanned preceding relay %d times in generation %d", a.reads, i)
		}
		a.reads = 0
	}
}

// A renamed node keeps its endpoint and so its path; the dialer must still
// find it. One whose endpoint left the provider must not dial another.
func TestHedgeTunRenamedMember(t *testing.T) {
	a := testRelay{provider: "a", addr: "127.0.0.1:101"}
	pd := &testSubscription{version: 1, proxies: []C.Proxy{a}}
	s := &hedgeTunState{gb: NewGroupBase(GroupBaseOption{Type: C.HedgeTun, Providers: []P.ProxyProvider{pd}})}
	m := s.members()[0]
	before := s.relayPaths(s.members())
	m.name = "old name"
	dial := s.dialer(m)
	pd.version++
	if _, err := dial(context.Background(), "127.0.0.1:443"); err == nil || err.Error() != a.addr {
		t.Fatalf("renamed member: %v", err)
	}
	renamed := s.members()
	renamed[0].name = "new name"
	if after := s.relayPaths(renamed); after[0].Key != before[0].Key {
		t.Fatalf("key changed from %q to %q with the name", before[0].Key, after[0].Key)
	}
	pd.proxies = []C.Proxy{testRelay{provider: "b", addr: "127.0.0.1:102"}}
	pd.version++
	if _, err := dial(context.Background(), "127.0.0.1:443"); err == nil || err.Error() == "127.0.0.1:102" {
		t.Fatalf("dialed another endpoint: %v", err)
	}
}

// lockedSubscription can be updated while a tunnel runs.
type lockedSubscription struct {
	testSubscription
	mu sync.Mutex
}

func (p *lockedSubscription) set(proxies []C.Proxy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.proxies = proxies
	p.version++
}

func (p *lockedSubscription) Version() uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.testSubscription.Version()
}

func (p *lockedSubscription) Proxies() []C.Proxy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.testSubscription.Proxies()
}

// A provider update reaches the running tunnel, and an empty one does not.
func TestHedgeTunFollowsProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testRelay{provider: "a", addr: "127.0.0.1:101"}
		b := testRelay{provider: "a", addr: "127.0.0.1:102"}
		pd := &lockedSubscription{}
		pd.set([]C.Proxy{a})
		h, err := NewHedgeTun(GroupCommonOption{Name: "test"}, map[string]any{"server": "127.0.0.1:443", "psk": strings.Repeat("ab", 16)}, nil, []P.ProxyProvider{pd})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		if _, err := h.state.start(); err != nil {
			t.Fatal(err)
		}
		for _, step := range []struct {
			proxies []C.Proxy
			want    int
		}{{[]C.Proxy{a, b}, 2}, {nil, 2}, {[]C.Proxy{b}, 1}} {
			time.Sleep(hedgeTunFollow / 2)
			pd.set(step.proxies)
			time.Sleep(hedgeTunFollow)
			synctest.Wait()
			if got := h.state.dialed(); len(got) != step.want {
				t.Fatalf("after an update to %d members: %v", len(step.proxies), got)
			}
		}
	})
}
