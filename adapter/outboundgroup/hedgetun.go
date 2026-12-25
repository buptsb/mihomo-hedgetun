package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"hedgetun/hedgeconn"
)

// hedgeTunProviderGrace bounds how long the tunnel may start without a
// provider that has not finished its first load: its fetch can hang, and
// it must not hold every connection hostage for good.
const hedgeTunProviderGrace = 30 * time.Second

var errHedgeTunUDP = errors.New("hedgetun carries TCP only")

// HedgeTun is a hedgetun client as a proxy group: one tunnel to a hedgetun
// server with a connection through every member (the available set). The
// best sched.max_selected_paths members by round trip (the workset, default
// 8) carry traffic, and the active set is chosen within the workset. Every
// connection routed to the group becomes a tunnel session
// (third_party/hedgetun, hedgeconn).
type HedgeTun struct {
	*GroupBase
	state    *hedgeTunState
	warmOnce sync.Once
}

// hedgeTunState is the running part. It is apart from HedgeTun so that its
// goroutines do not keep the group reachable: on a config reload mihomo
// drops the old group without closing it, and the group's finalizer then
// stops the tunnel, like outbound.NewAutoCloseProxyAdapter does for
// proxies. Connections hold the group, so they keep the tunnel.
type hedgeTunState struct {
	name      string
	gb        *GroupBase
	cfg       *hedgeconn.Config
	providers []P.ProxyProvider
	created   time.Time
	ctx       context.Context
	cancel    context.CancelFunc

	mu        sync.Mutex
	starting  *hedgeTunStart
	client    *hedgeconn.Client
	paths     []string              // the members the tunnel dials
	endpoints map[string]relayOwner // live or dialing, including forks
}

func (h *HedgeTun) Now() string {
	return ""
}

// DialContext implements C.ProxyAdapter
func (h *HedgeTun) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	cl, err := h.state.startContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", h.Name(), err)
	}
	c, err := cl.Dial(ctx, metadata.RemoteAddress())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", h.Name(), err)
	}
	return outbound.NewConn(N.NewRefConn(c, h), h), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (h *HedgeTun) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	return nil, fmt.Errorf("%s: %w", h.Name(), errHedgeTunUDP)
}

// SupportUDP implements C.ProxyAdapter
func (h *HedgeTun) SupportUDP() bool {
	return false
}

// IsL3Protocol implements C.ProxyAdapter
func (h *HedgeTun) IsL3Protocol(metadata *C.Metadata) bool {
	return false
}

// Unwrap implements C.ProxyAdapter: sessions go over several members at
// once, so there is no single one to extract.
func (h *HedgeTun) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	return nil
}

// MarshalJSON implements C.ProxyAdapter
func (h *HedgeTun) MarshalJSON() ([]byte, error) {
	all := []string{}
	for _, proxy := range h.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	return json.Marshal(map[string]any{
		"type":          h.Type().String(),
		"now":           h.Now(),
		"all":           all,
		"paths":         h.state.dialed(),
		"hidden":        h.Hidden(),
		"icon":          h.Icon(),
		"emptyFallback": h.EmptyFallback().Name(),
	})
}

// Close implements C.ProxyAdapter
func (h *HedgeTun) Close() error {
	h.state.close()
	return nil
}

func (h *HedgeTun) Providers() []P.ProxyProvider {
	return h.providers
}

func (h *HedgeTun) Proxies() []C.Proxy {
	return h.GetProxies(false)
}

// One startup attempt belongs to the group. Individual dials may time
// out while it waits on relay DNS without cancelling other callers.
type hedgeTunStart struct {
	done   chan struct{}
	client *hedgeconn.Client
	err    error
}

func (s *hedgeTunState) start() (*hedgeconn.Client, error) {
	return s.startContext(context.Background())
}

func (s *hedgeTunState) startContext(ctx context.Context) (*hedgeconn.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if cl := s.client; cl != nil {
		s.mu.Unlock()
		return cl, nil
	}
	attempt := s.starting
	if attempt == nil {
		attempt = &hedgeTunStart{done: make(chan struct{})}
		s.starting = attempt
		go s.runStart(attempt)
	}
	s.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-attempt.done:
		return attempt.client, attempt.err
	}
}

func (s *hedgeTunState) runStart(attempt *hedgeTunStart) {
	cl, err := s.open()
	s.mu.Lock()
	defer s.mu.Unlock()
	if cl != nil {
		s.client, s.paths = cl, cl.Paths()
	}
	attempt.client, attempt.err = cl, err
	s.starting = nil
	close(attempt.done)
	if cl != nil && s.ctx.Err() == nil {
		go s.follow(cl)
	}
}

// hedgeTunFollow is how often a running tunnel looks for changed members.
const hedgeTunFollow = 10 * time.Second

// follow keeps the running tunnel's relays in step with the group's members
// as its providers update. An empty list is more likely a broken
// subscription than a wish, so it changes nothing.
func (s *hedgeTunState) follow(cl *hedgeconn.Client) {
	_, last := s.gb.proxySnapshot(false)
	// The first round also covers an update since the tunnel's own snapshot.
	pending := true
	t := time.NewTicker(hedgeTunFollow)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-s.ctx.Done():
			return
		}
		_, generation := s.gb.proxySnapshot(false)
		if generation == 0 || generation == last && !pending {
			continue
		}
		paths := s.relayPaths(s.members())
		if len(paths) == 0 {
			continue
		}
		added, removed, err := cl.SetPaths(s.ctx, paths)
		if s.ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Warnln("[%s] updating members: %v", s.name, err)
		}
		last, pending = generation, false
		s.mu.Lock()
		s.paths = cl.Paths()
		s.mu.Unlock()
		if len(added)+len(removed) > 0 {
			log.Infoln("[%s] members changed: added %v, removed %v", s.name, added, removed)
		}
	}
}

// open runs without the state lock. Only one attempt can reach it at a time.
func (s *hedgeTunState) open() (*hedgeconn.Client, error) {
	if s.created.IsZero() {
		s.created = time.Now()
	}
	// Readiness must precede the snapshot. A provider can finish loading
	// immediately after GetProxies returns its last empty list.
	ready := providersReady(s.providers)
	if !ready && time.Since(s.created) < hedgeTunProviderGrace {
		return nil, errors.New("providers still loading")
	}
	members := s.members()
	if len(members) == 0 {
		return nil, errors.New("no members yet")
	}
	if !ready {
		log.Warnln("[%s] starting without every provider loaded", s.name)
	}
	paths := s.relayPaths(members)
	s.cfg.OnStatus(s.logStatus)
	cl, err := hedgeconn.Start(s.ctx, s.cfg, paths)
	if err != nil {
		return nil, err
	}
	names := cl.Paths()
	log.Infoln("[%s] hedgetun to %s over %d members: %v", s.name, s.cfg.Server(), len(names), names)
	aliases := cl.Aliases()
	if omitted := len(paths) - len(aliases) - len(names); omitted > 0 {
		log.Warnln("[%s] omitted %d endpoints beyond the tunnel path limit", s.name, omitted)
	}
	for _, a := range aliases {
		log.Infoln("[%s] %s is another name for %s — not dialed", s.name, a.Name, a.Same)
	}
	return cl, nil
}

// logStatus reports the tunnel's state changes. Without it a wrong key or a
// dead server only shows as connections that hang.
func (s *hedgeTunState) logStatus(st hedgeconn.Status) {
	switch {
	case !st.Up:
		log.Warnln("[%s] tunnel is down, none of %d relays connected: %s", s.name, st.Total, st.Reason)
	case st.Reason != "":
		log.Infoln("[%s] tunnel is up over %d of %d relays; most common failure: %s", s.name, st.Connected, st.Total, st.Reason)
	default:
		log.Infoln("[%s] tunnel is up over %d of %d relays", s.name, st.Connected, st.Total)
	}
}

// relayPaths describes the members to hedgeconn. A path is identified by
// its endpoint, so renaming a node does not interrupt it.
func (s *hedgeTunState) relayPaths(members []member) []hedgeconn.Path {
	counts := make(map[string]int)
	for _, m := range members {
		counts[m.name]++
	}
	paths := make([]hedgeconn.Path, len(members))
	ordinals := map[proxyKey]int{}
	for i, m := range members {
		label := m.name
		if counts[label] > 1 && m.provider != "" {
			label = m.provider + "/" + label
		}
		if m.exact {
			ordinals[m.proxyKey]++
			label += " #" + strconv.Itoa(ordinals[m.proxyKey])
		}
		key := relayEndpoint(m.addr)
		if m.addr == "" {
			key = m.provider + "\x00" + m.name
		}
		paths[i] = hedgeconn.Path{Name: label, Key: key, Addr: m.addr, Dial: s.dialer(m)}
	}
	return paths
}

// WarmUp is called by the executor once DNS and the inner dialer are ready.
// Construction alone must not open paths, log files or debug listeners.
func (h *HedgeTun) WarmUp() {
	h.warmOnce.Do(func() { go h.state.warm() })
}

// warm starts the tunnel as soon as every provider has loaded and the
// group has members, so the first connection does not wait for its
// handshakes.
func (s *hedgeTunState) warm() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if _, err := s.start(); err == nil || s.ctx.Err() != nil {
			return
		}
		select {
		case <-t.C:
		case <-s.ctx.Done():
			return
		}
	}
}

// providerLoad is the part of a provider the tunnel waits on: what kind of
// vehicle feeds it, and whether its first load has completed.
type providerLoad interface {
	VehicleType() P.VehicleType
	Version() uint32
}

// providersReady reports whether every subscription the group uses has
// finished its first load (Version counts loads, so 0 is "not yet"). The
// executor initializes providers concurrently, and the member list is fixed
// the moment the tunnel starts (D52), so the first provider done must not
// fix it alone: with two subscriptions, the one with a hundred lines
// loaded 8 ms before the one with two thousand, and the tunnel came up
// over the small one only (D63).
func providersReady[Pd providerLoad](ps []Pd) bool {
	for _, pd := range ps {
		switch pd.VehicleType() {
		case P.Compatible, P.Inline:
			continue // config-backed providers are populated at construction
		}
		if pd.Version() == 0 {
			return false
		}
	}
	return true
}

type proxyKey struct{ name, provider string }

// member is one candidate relay: a proxy's name and the address it dials.
type member struct {
	proxyKey
	addr       string
	exact      bool // the provider uses this name for distinct endpoints
	generation uint64
	index      int // position in that generation, -1 if absent
}

// members are the relays: the group's proxies, one per server address.
// COMPATIBLE (an empty group's fallback) is no relay.
//
// Drop identical addresses cheaply. hedgeconn.Start resolves the remaining
// aliases and enforces the path limit on distinct IP and port pairs.
func (s *hedgeTunState) members() []member {
	var out []member
	seen := map[string]bool{}
	first := map[proxyKey]string{}
	exact := map[proxyKey]bool{}
	proxies, generation := s.gb.proxySnapshot(false)
	for i, p := range proxies {
		if p == nil || p.Type() == C.Compatible {
			continue
		}
		addr := p.Addr()
		key := proxyKey{p.Name(), p.ProxyInfo().ProviderName}
		if prev, ok := first[key]; ok && prev != addr {
			exact[key] = true
		}
		first[key] = addr
		if addr != "" {
			if seen[addr] {
				continue
			}
			seen[addr] = true
		}
		out = append(out, member{proxyKey: key, addr: addr, generation: generation, index: i})
	}
	for i := range out {
		out[i].exact = exact[out[i].proxyKey]
	}
	return out
}

// relayIPs resolves a relay's host exactly as mihomo does when it dials a
// proxy, so that the identity hedgeconn tells relays apart by is the machine
// the group will really connect to: the proxy-server resolver answers with
// real addresses even when mihomo's own DNS hands out fake IPs, and
// resolver.LookupIPWithResolver falls back to mihomo's system resolver when
// there is no DNS config. It must never reach net.DefaultResolver: main
// replaces its dialer with one that dumps every stack and exits.
func relayIPs(ctx context.Context, host string) ([]net.IP, error) {
	r := resolver.ProxyServerHostResolver
	if r == nil {
		r = resolver.DefaultResolver
	}
	if r == nil && resolver.SystemResolver == nil {
		return nil, errors.New("no resolver yet") // hedgeconn keeps the path
	}
	addrs, err := resolver.LookupIPWithResolver(ctx, host, r)
	if err != nil {
		return nil, err
	}
	return toIPs(addrs), nil
}

func toIPs(addrs []netip.Addr) []net.IP {
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.Unmap().AsSlice())
	}
	return ips
}

// A unique name follows replacements in its original provider. If that
// provider has several endpoints with the name, redial the original one.
// Another endpoint may already have its own path through this tunnel.
// If the name is gone, the node may have been renamed: use its endpoint.
func (m member) lookup(proxies []C.Proxy) int {
	replacement := -1
	ambiguous := false
	for i, p := range proxies {
		if p == nil || p.Name() != m.name || p.ProxyInfo().ProviderName != m.provider || p.Type() == C.Compatible {
			continue
		}
		if p.Addr() == m.addr {
			return i
		}
		if replacement >= 0 && proxies[replacement].Addr() != p.Addr() {
			ambiguous = true
		}
		replacement = i
	}
	if replacement < 0 && m.addr != "" {
		return slices.IndexFunc(proxies, func(p C.Proxy) bool {
			return p != nil && p.Type() != C.Compatible && p.Addr() == m.addr
		})
	}
	if m.exact || ambiguous {
		return -1
	}
	return replacement
}

// A provider can move two previously distinct members onto one endpoint.
// Track the actual address of every pending or open dial. A single dialer
// owns the endpoint until its last sibling closes, even across refreshes.
type relayOwner struct {
	member *member
	count  int
}

func relayEndpoint(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		return net.JoinHostPort(strings.ToLower(host), port)
	}
	return addr
}

func (s *hedgeTunState) reserveEndpoint(addr string, key *member) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	owner := s.endpoints[addr]
	if owner.member != nil && owner.member != key {
		return false
	}
	if s.endpoints == nil {
		s.endpoints = make(map[string]relayOwner)
	}
	s.endpoints[addr] = relayOwner{key, owner.count + 1}
	return true
}

func (s *hedgeTunState) releaseEndpoint(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	owner := s.endpoints[addr]
	if owner.count <= 1 {
		delete(s.endpoints, addr)
		return
	}
	owner.count--
	s.endpoints[addr] = owner
}

type hedgeTunRelayConn struct {
	net.Conn
	closeOnce func() error
}

func (c *hedgeTunRelayConn) Close() error { return c.closeOnce() }

func (s *hedgeTunState) dialer(key member) func(ctx context.Context, server string) (net.Conn, error) {
	// Forks can redial concurrently. Cache an index and endpoint key
	// so we can release old providers and proxies after a refresh.
	endpoint := relayEndpoint(key.addr)
	var mu sync.Mutex
	return func(ctx context.Context, server string) (net.Conn, error) {
		proxies, generation := s.gb.proxySnapshot(false)
		mu.Lock()
		if generation == 0 || generation != key.generation {
			key.index = key.lookup(proxies)
			if key.index >= 0 {
				endpoint = relayEndpoint(proxies[key.index].Addr())
			}
			key.generation = generation
		}
		index, addr := key.index, endpoint
		mu.Unlock()
		if index < 0 {
			return nil, fmt.Errorf("%s from provider %q is no longer a member", key.name, key.provider)
		}
		host, port, err := net.SplitHostPort(server)
		if err != nil {
			return nil, err
		}
		portNum, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, err
		}
		metadata := &C.Metadata{NetWork: C.TCP, DstPort: uint16(portNum)}
		if ip, err := netip.ParseAddr(host); err == nil {
			metadata.DstIP = ip
		} else {
			metadata.Host = host
		}
		proxy := proxies[index]
		if addr == "" {
			return proxy.DialContext(ctx, metadata)
		}
		if !s.reserveEndpoint(addr, &key) {
			return nil, fmt.Errorf("%s from provider %q shares an endpoint with another relay", key.name, key.provider)
		}
		c, err := proxy.DialContext(ctx, metadata)
		if err != nil {
			s.releaseEndpoint(addr)
			return nil, err
		}
		return &hedgeTunRelayConn{Conn: c, closeOnce: sync.OnceValue(func() error {
			defer s.releaseEndpoint(addr)
			return c.Close()
		})}, nil
	}
}

func (s *hedgeTunState) dialed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.paths...)
}

func (s *hedgeTunState) close() {
	s.cancel()
	s.mu.Lock()
	if attempt := s.starting; attempt != nil {
		// Cancellation prevents new attempts. Wait for this one to
		// publish its result before detaching the client.
		s.mu.Unlock()
		<-attempt.done
		s.mu.Lock()
	}
	cl := s.client
	s.client = nil
	s.mu.Unlock()
	if cl != nil {
		log.Debugln("[%s] closing hedgetun", s.name)
		_ = cl.Close()
	}
}

func NewHedgeTun(option GroupCommonOption, config map[string]any, emptyFallback C.Proxy, providers []P.ProxyProvider) (*HedgeTun, error) {
	cfg, err := hedgeconn.ParseConfig(config)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", option.Name, err)
	}
	gb := NewGroupBase(GroupBaseOption{
		Name:           option.Name,
		Type:           C.HedgeTun,
		Hidden:         option.Hidden,
		Icon:           option.Icon,
		Filter:         option.Filter,
		ExcludeFilter:  option.ExcludeFilter,
		ExcludeType:    option.ExcludeType,
		TestTimeout:    option.TestTimeout,
		MaxFailedTimes: option.MaxFailedTimes,
		EmptyFallback:  emptyFallback,
		Providers:      providers,
	})
	cfg.SetLookup(relayIPs)
	ctx, cancel := context.WithCancel(context.Background())
	state := &hedgeTunState{
		name:      option.Name,
		gb:        gb,
		cfg:       cfg,
		providers: providers,
		ctx:       ctx,
		cancel:    cancel,
	}
	h := &HedgeTun{GroupBase: gb, state: state}
	// Stopping waits for the tunnel's goroutines; keep that off the
	// runtime's single finalizer goroutine.
	runtime.SetFinalizer(h, func(h *HedgeTun) { go h.state.close() })
	return h, nil
}
