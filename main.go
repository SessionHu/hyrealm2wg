package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/apernet/hysteria/extras/v2/realm"
)

type config struct {
	network string // "udp4" | "udp6" | "udp"
	stun    realm.STUNConfig
	punch   realm.PunchConfig
	wg      *wgHandoff // nil unless -wg-if is given
}

type result struct {
	Mode       string        `json:"mode"`
	LocalPort  int           `json:"local_port"`
	LocalAddrs []string      `json:"local_addrs"`
	PeerAddr   string        `json:"peer_addr"`
	WG         *handoffStats `json:"wg,omitempty"`

	punchedAt time.Time // when Punch/Respond returned; used by -verify
}

type verifyOpts struct {
	on  bool
	dur time.Duration
}

func main() {
	var (
		realmURI  = flag.String("realm", "", "realm://TOKEN@host[:port]/name[?lport=N]")
		mode      = flag.String("mode", "", "wait | connect")
		stunList  = flag.String("stun", "stun.l.google.com:19302,stun.cloudflare.com:3478", "comma-separated STUN servers")
		family    = flag.String("family", "4", "4 | 6 | any")
		once      = flag.Bool("once", false, "wait mode: exit after the first successful punch")
		punchTO   = flag.Duration("punch-timeout", 10*time.Second, "punch timeout")
		punchIv   = flag.Duration("punch-interval", 100*time.Millisecond, "punch hello interval")
		verifyF   = flag.Bool("verify", false, "after punching: close socket, re-bind same port, ping/pong with peer (implies -once)")
		verifyD   = flag.Duration("verify-duration", 10*time.Second, "how long to exchange ping/pong")
		wgIf      = flag.String("wg-if", "", "existing WireGuard interface to hand the punched port to")
		wgPeer    = flag.String("wg-peer", "", "base64 public key of the peer on -wg-if (must already be configured there)")
		keepalive = flag.Duration("keepalive", 25*time.Second, "PersistentKeepalive set on the peer at hand-off")
		wgWait    = flag.Duration("wg-wait", 15*time.Second, "how long to watch for the handshake after hand-off")
		release   = flag.Bool("release-port", false, "if -wg-if currently listens on the lport, move it to a random port first")
	)
	flag.Parse()
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	if *realmURI == "" || (*mode != "wait" && *mode != "connect") {
		flag.Usage()
		os.Exit(2)
	}

	cfg := config{}
	var fam realm.AddrFamily
	switch *family {
	case "4":
		cfg.network, fam = "udp4", realm.AddrFamilyIPv4
	case "6":
		cfg.network, fam = "udp6", realm.AddrFamilyIPv6
	case "any":
		cfg.network, fam = "udp", realm.AddrFamilyAny
	default:
		log.Fatalf("bad -family %q", *family)
	}
	cfg.stun = realm.STUNConfig{
		Servers:  strings.Split(*stunList, ","),
		Timeout:  3 * time.Second,
		Resolver: net.DefaultResolver,
		Family:   fam,
	}
	cfg.punch = realm.PunchConfig{Timeout: *punchTO, Interval: *punchIv, Family: fam}

	ra, err := realm.ParseAddr(*realmURI)
	if err != nil {
		log.Fatalf("parse realm addr: %v", err)
	}
	cl, err := realm.NewClientFromAddr(ra, &http.Client{})
	if err != nil {
		log.Fatalf("realm client: %v", err)
	}

	if *wgIf != "" {
		if *verifyF {
			log.Fatal("-verify and -wg-if are mutually exclusive")
		}
		h, err := newWGHandoff(*wgIf, *wgPeer, ra.LocalPort, *keepalive, *wgWait, *release)
		if err != nil {
			log.Fatalf("wireguard: %v", err)
		}
		defer h.Close()
		cfg.wg = h
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch *mode {
	case "connect":
		res, err := runConnect(ctx, cl, ra, cfg)
		if res == nil {
			log.Fatalf("connect: %v", err)
		}
		if *verifyF {
			rep, verr := verify(ctx, "connect", cfg.network, res.LocalPort, res.PeerAddr, res.punchedAt, *verifyD)
			emit(res)
			emitVerify(rep, verr)
		} else {
			emit(res)
		}
		if err != nil { // punched, but the WireGuard hand-off failed
			log.Fatalf("connect: %v", err)
		}
	case "wait":
		if err := runWait(ctx, cl, ra, cfg, *once, verifyOpts{on: *verifyF, dur: *verifyD}); err != nil && ctx.Err() == nil {
			log.Fatalf("wait: %v", err)
		}
	}
}

// ---------------------------------------------------------------- connect side

func runConnect(ctx context.Context, cl *realm.Client, ra *realm.Addr, c config) (*result, error) {
	// The socket must be bound to the port WireGuard will use later.
	conn, port, err := listen(c.network, ra.LocalPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close() // closed as soon as we return: this is the hand-off point

	local, err := realm.Discover(ctx, conn, c.stun)
	if err != nil {
		return nil, fmt.Errorf("stun: %w", err)
	}
	log.Printf("local port %d, external addrs %v", port, local)

	meta, err := realm.NewPunchMetadata()
	if err != nil {
		return nil, err
	}
	resp, err := cl.Connect(ctx, ra.RealmID, realm.ConnectRequest{
		Addresses:     strs(local),
		PunchMetadata: meta,
	})
	if err != nil {
		return nil, fmt.Errorf("rendezvous connect: %w", err)
	}
	peer, err := parseAddrs(resp.Addresses)
	if err != nil {
		return nil, err
	}
	log.Printf("peer addrs %v, punching", peer)

	// Punch owns reads on conn until it returns.
	pr, err := realm.Punch(ctx, conn, local, peer, meta, c.punch)
	punchedAt := time.Now()
	if err != nil {
		return nil, fmt.Errorf("punch: %w", err)
	}
	res := &result{Mode: "connect", LocalPort: port, LocalAddrs: strs(local), PeerAddr: pr.PeerAddr.String(), punchedAt: punchedAt}
	if c.wg != nil {
		conn.Close() // free the port first, then give it to WireGuard
		st, err := c.wg.apply(ctx, port, res.PeerAddr, punchedAt)
		res.WG = st
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// ------------------------------------------------------------------- wait side

type waiter struct {
	cl           *realm.Client
	ra           *realm.Addr
	cfg          config
	vo           verifyOpts
	connMu       sync.Mutex // guards raw, pc, puncher, port, and single-flight STUN
	raw          net.PacketConn
	pc           *realm.PunchPacketConn
	puncher      *realm.ServerPuncher
	puncherClose context.CancelFunc
	port         int
}

func runWait(ctx context.Context, cl *realm.Client, ra *realm.Addr, c config, once bool, vo verifyOpts) error {
	w := &waiter{cl: cl, ra: ra, cfg: c, vo: vo, port: ra.LocalPort}
	defer w.closeConn()

	if err := w.ensureConn(ctx); err != nil {
		return err
	}

	for ctx.Err() == nil {
		done, err := w.session(ctx, once)
		if done {
			return err
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("session ended: %v; re-registering in 2s", err)
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}
	return ctx.Err()
}

// ensureConn binds the punch UDP socket if it is not currently open. If WireGuard is
// holding the target port from an earlier hand-off, it moves WireGuard off the port first.
// Caller must hold w.connMu or call via ensureConn.
func (w *waiter) ensureConnLocked(parent context.Context) error {
	if w.raw != nil {
		return nil
	}
	// If ra.LocalPort == 0, let the kernel pick a fresh port on re-bind rather than
	// colliding with WireGuard's previous ephemeral port (unless we explicitly release it).
	bindPort := w.ra.LocalPort
	if w.cfg.wg != nil && bindPort != 0 {
		if err := w.cfg.wg.releasePort(bindPort); err != nil {
			return err
		}
	}

	var raw net.PacketConn
	var port int
	var err error
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, port, err = listen(w.cfg.network, bindPort)
		if err == nil {
			break
		}
		if parent.Err() != nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}

	pc, err := realm.NewPunchPacketConn(raw, 64)
	if err != nil {
		raw.Close()
		return err
	}
	// PunchPacketConn demultiplexes punch/STUN packets inside ReadFrom; drain everything else.
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	pctx, pcancel := context.WithCancel(parent)
	puncher, err := realm.NewServerPuncher(pctx, pc)
	if err != nil {
		pcancel()
		raw.Close()
		return err
	}

	w.raw = raw
	w.pc = pc
	w.puncher = puncher
	w.puncherClose = pcancel
	w.port = port
	return nil
}

func (w *waiter) ensureConn(ctx context.Context) error {
	w.connMu.Lock()
	defer w.connMu.Unlock()
	return w.ensureConnLocked(ctx)
}

func (w *waiter) closeConn() {
	w.connMu.Lock()
	defer w.connMu.Unlock()
	if w.puncherClose != nil {
		w.puncherClose()
		w.puncherClose = nil
	}
	if w.raw != nil {
		_ = w.raw.Close()
		w.raw = nil
		w.pc = nil
		w.puncher = nil
	}
}

// discover runs STUN if the punch socket is currently open. If mustOpen is true and the
// socket was handed off to WireGuard, it reclaims the port and opens the socket first.
// If mustOpen is false and WireGuard owns the port, it returns (nil, nil) so heartbeats
// do not disrupt an active WireGuard tunnel.
func (w *waiter) discover(ctx context.Context, mustOpen bool) ([]netip.AddrPort, error) {
	w.connMu.Lock()
	defer w.connMu.Unlock()
	if w.raw == nil {
		if !mustOpen {
			return nil, nil
		}
		if err := w.ensureConnLocked(ctx); err != nil {
			return nil, err
		}
	}
	return realm.DiscoverWithDemux(ctx, w.pc, w.cfg.stun)
}

// session registers the realm, keeps it alive and serves punch events until the
// session breaks (returns done=false) or, with once, the first punch succeeds.
func (w *waiter) session(parent context.Context, once bool) (bool, error) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)

	// Note: if WireGuard is already active from a prior session and the realm HTTP stream
	// merely reconnected, avoid tearing down the live WireGuard port just to re-register
	// ONLY if we already know local addrs? On fresh session start we need valid external
	// addresses to register, so mustOpen=true here.
	local, err := w.discover(ctx, true)
	if err != nil {
		return false, fmt.Errorf("stun: %w", err)
	}
	log.Printf("local port %d, external addrs %v", w.port, local)

	reg, err := w.cl.Register(ctx, w.ra.RealmID, strs(local))
	if err != nil {
		return false, fmt.Errorf("register: %w", err)
	}
	sid := reg.SessionID
	log.Printf("registered realm %q, ttl=%d", w.ra.RealmID, reg.TTL)
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer dcancel()
		_ = w.cl.Deregister(dctx, w.ra.RealmID, sid)
	}()

	var localMu sync.Mutex
	getLocal := func() []netip.AddrPort {
		localMu.Lock()
		defer localMu.Unlock()
		return local
	}
	setLocal := func(as []netip.AddrPort) {
		localMu.Lock()
		local = as
		localMu.Unlock()
	}

	go w.heartbeat(ctx, cancel, sid, reg.TTL, getLocal, setLocal)

	es, err := w.cl.Events(ctx, w.ra.RealmID, sid)
	if err != nil {
		return false, fmt.Errorf("events: %w", err)
	}
	defer es.Close()
	go func() { <-ctx.Done(); es.Close() }()

	for {
		ev, err := es.Next()
		if err != nil {
			if cause := context.Cause(ctx); cause != nil {
				err = cause
			}
			return false, err
		}
		res, fresh, err := w.respond(parent, ctx, sid, getLocal(), ev)
		if err != nil {
			log.Printf("punch attempt failed: %v", err)
			continue
		}
		setLocal(fresh)

		if w.cfg.wg != nil {
			punchPort := res.LocalPort
			w.closeConn() // free the port first, then give it to WireGuard
			st, werr := w.cfg.wg.apply(ctx, punchPort, res.PeerAddr, res.punchedAt)
			res.WG = st
			emit(res)
			if once {
				return true, werr
			}
			if werr != nil {
				log.Printf("wireguard hand-off error: %v", werr)
			}
			continue
		}
		if w.vo.on {
			// -verify explicitly implies -once (see flag help).
			punchPort := res.LocalPort
			w.closeConn()
			rep, verr := verify(ctx, "wait", w.cfg.network, punchPort, res.PeerAddr, res.punchedAt, w.vo.dur)
			emit(res)
			emitVerify(rep, verr)
			return true, nil
		}
		emit(res)
		if once {
			return true, nil
		}
	}
}

func (w *waiter) heartbeat(
	ctx context.Context,
	cancel context.CancelCauseFunc,
	sid string,
	ttl int,
	getLocal func() []netip.AddrPort,
	setLocal func([]netip.AddrPort),
) {
	next := func(ttl int) time.Duration {
		d := time.Duration(ttl) * time.Second / 2
		if d < time.Second {
			d = time.Second
		}
		return d
	}
	t := time.NewTimer(next(ttl))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		req := realm.HeartbeatRequest{}
		if addrs, err := w.discover(ctx, false); err != nil {
			log.Printf("heartbeat stun: %v", err)
			req.Addresses = strs(getLocal())
		} else if len(addrs) > 0 {
			setLocal(addrs)
			req.Addresses = strs(addrs)
		} else {
			// WireGuard currently owns the UDP port; keep advertising the last known
			// external addresses (WireGuard's keepalive maintains the NAT mapping).
			req.Addresses = strs(getLocal())
		}
		resp, err := w.cl.Heartbeat(ctx, w.ra.RealmID, sid, req)
		if err != nil {
			cancel(fmt.Errorf("heartbeat: %w", err))
			return
		}
		if resp.TTL > 0 {
			ttl = resp.TTL
		}
		t.Reset(next(ttl))
	}
}

func (w *waiter) respond(parent, ctx context.Context, sid string, lastLocal []netip.AddrPort, ev *realm.PunchEvent) (*result, []netip.AddrPort, error) {
	peer, err := parseAddrs(ev.Addresses)
	if err != nil {
		return nil, nil, err
	}

	// Ensure the punch socket is bound (reclaiming the port from WireGuard if needed)
	// and run fresh STUN before posting ConnectResponse.
	w.connMu.Lock()
	if err := w.ensureConnLocked(parent); err != nil {
		w.connMu.Unlock()
		return nil, nil, fmt.Errorf("reclaim punch port: %w", err)
	}
	fresh, err := realm.DiscoverWithDemux(ctx, w.pc, w.cfg.stun)
	puncher := w.puncher
	port := w.port
	w.connMu.Unlock()

	if err != nil {
		log.Printf("connect-time stun failed (%v); using last-known addresses", err)
		fresh = lastLocal
	}
	if err := w.cl.ConnectResponse(ctx, w.ra.RealmID, sid, ev.Nonce, strs(fresh)); err != nil {
		return nil, nil, fmt.Errorf("connect-response: %w", err)
	}
	log.Printf("peer addrs %v, responding", peer)
	pr, err := puncher.Respond(ctx, ev.Nonce, fresh, peer, ev.PunchMetadata, w.cfg.punch)
	punchedAt := time.Now()
	if err != nil {
		return nil, nil, fmt.Errorf("respond: %w", err)
	}
	res := &result{Mode: "wait", LocalPort: port, LocalAddrs: strs(fresh), PeerAddr: pr.PeerAddr.String(), punchedAt: punchedAt}
	return res, fresh, nil
}

// --------------------------------------------------------------------- helpers

func listen(network string, port int) (net.PacketConn, int, error) {
	conn, err := net.ListenPacket(network, fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, 0, fmt.Errorf("listen %s :%d: %w", network, port, err)
	}
	return conn, conn.LocalAddr().(*net.UDPAddr).Port, nil
}

func strs(as []netip.AddrPort) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return out
}

func parseAddrs(ss []string) ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(ss))
	for _, s := range ss {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, fmt.Errorf("bad address %q: %w", s, err)
		}
		out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	return out, nil
}

func emit(r *result) {
	_ = json.NewEncoder(os.Stdout).Encode(r)
}

// ---------------------------------------------------------------------- verify

type verifyReport struct {
	Mode          string  `json:"mode"`
	PunchToBindMs float64 `json:"punch_to_bind_ms"`       // Punch returned -> new socket bound
	BindAttempts  int     `json:"bind_attempts"`          // >1 means the port was briefly still busy
	FirstRxMs     float64 `json:"first_rx_after_bind_ms"` // -1: nothing received
	FirstRxKind   string  `json:"first_rx_kind"`
	Tx            int32   `json:"tx"`
	RxPing        int32   `json:"rx_ping"`
	RxPong        int32   `json:"rx_pong"` // >0 means: our packet reached the peer AND its reply came back
	OK            bool    `json:"ok"`
}

const (
	pingMsg = "hyrealm2wg-ping"
	pongMsg = "hyrealm2wg-pong"
)

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// verify re-binds the punch port with an ordinary socket (stand-in for WireGuard) and
// exchanges ping/pong with the peer for dur. The caller must have closed the punch
// socket already.
func verify(ctx context.Context, mode, network string, port int, peerStr string, punchedAt time.Time, dur time.Duration) (*verifyReport, error) {
	peer, err := netip.ParseAddrPort(peerStr)
	if err != nil {
		return nil, err
	}
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())

	var conn net.PacketConn
	attempts := 0
	for {
		attempts++
		conn, err = net.ListenPacket(network, fmt.Sprintf(":%d", port))
		if err == nil {
			break
		}
		if ctx.Err() != nil || time.Since(punchedAt) > 2*time.Second {
			return nil, fmt.Errorf("re-bind :%d: %w", port, err)
		}
		time.Sleep(time.Millisecond)
	}
	defer conn.Close()
	bound := time.Now()
	rep := &verifyReport{Mode: mode, PunchToBindMs: ms(bound.Sub(punchedAt)), BindAttempts: attempts, FirstRxMs: -1}
	log.Printf("verify: re-bound :%d %.3f ms after punch (attempts=%d); exchanging ping/pong for %s", port, rep.PunchToBindMs, attempts, dur)

	var tx, rxPing, rxPong atomic.Int32
	end := bound.Add(dur)
	dst := net.UDPAddrFromAddrPort(peer)

	go func() { // sender
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			if _, err := conn.WriteTo([]byte(pingMsg), dst); err == nil {
				tx.Add(1)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if time.Now().After(end) {
					return
				}
			}
		}
	}()

	_ = conn.SetReadDeadline(end)
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			break // deadline reached (or closed)
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		ap := ua.AddrPort()
		if netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()) != peer {
			continue
		}
		kind := string(buf[:n])
		if kind != pingMsg && kind != pongMsg {
			continue
		}
		if rep.FirstRxMs < 0 {
			rep.FirstRxMs = ms(time.Since(bound))
			rep.FirstRxKind = kind
			log.Printf("verify: first packet from peer after %.3f ms (%s)", rep.FirstRxMs, kind)
		}
		if kind == pingMsg {
			rxPing.Add(1)
			_, _ = conn.WriteTo([]byte(pongMsg), dst)
		} else {
			rxPong.Add(1)
		}
	}
	rep.Tx, rep.RxPing, rep.RxPong = tx.Load(), rxPing.Load(), rxPong.Load()
	rep.OK = rep.RxPong > 0
	return rep, nil
}

func emitVerify(rep *verifyReport, err error) {
	if err != nil {
		log.Printf("verify failed: %v", err)
		return
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"verify": rep})
}
