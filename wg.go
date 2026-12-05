package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type wgHandoff struct {
	cl        *wgctrl.Client
	iface     string
	peer      wgtypes.Key
	keepalive time.Duration
	wait      time.Duration // how long to watch for the handshake after hand-off
}

type handoffStats struct {
	Iface       string  `json:"iface"`
	HandoffMs   float64 `json:"handoff_ms"`   // Punch returned -> netlink call returned
	HandshakeMs float64 `json:"handshake_ms"` // Punch returned -> new handshake seen; -1 if none
	OK          bool    `json:"ok"`
}

// newWGHandoff opens the netlink client and checks everything we can check before the
// punch, so that after the punch only one netlink call is left to do.
func newWGHandoff(iface, peerKey string, lport int, keepalive, wait time.Duration, release bool) (*wgHandoff, error) {
	if peerKey == "" {
		return nil, errors.New("-wg-peer (peer public key) is required with -wg-if")
	}
	key, err := wgtypes.ParseKey(peerKey)
	if err != nil {
		return nil, fmt.Errorf("bad -wg-peer: %w", err)
	}
	cl, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wgctrl: %w", err)
	}
	dev, err := cl.Device(iface)
	if err != nil {
		cl.Close()
		return nil, fmt.Errorf("open interface %s: %w", iface, err)
	}
	found := false
	for _, p := range dev.Peers {
		if p.PublicKey == key {
			found = true
			break
		}
	}
	if !found {
		cl.Close()
		return nil, fmt.Errorf("peer %s is not configured on %s (add it with its allowed-ips first)", peerKey, iface)
	}
	h := &wgHandoff{cl: cl, iface: iface, peer: key, keepalive: keepalive, wait: wait}
	// Fail fast at startup if -release-port wasn't passed and WireGuard already holds lport
	// (unless the caller will check handshake freshness first in daemon mode; even then,
	// requiring -release-port makes port reclamation explicit).
	if lport != 0 && dev.ListenPort == lport && !release {
		cl.Close()
		return nil, fmt.Errorf("%s currently listens on %d, the port the punch must use; "+
			"move it away first or pass -release-port", iface, lport)
	}
	return h, nil
}

func (h *wgHandoff) Close() { h.cl.Close() }

// handshakeAge returns (age, true, nil) if the peer has ever completed a handshake,
// or (0, false, nil) if LastHandshakeTime is zero.
func (h *wgHandoff) handshakeAge() (time.Duration, bool, error) {
	dev, err := h.cl.Device(h.iface)
	if err != nil {
		return 0, false, fmt.Errorf("read %s: %w", h.iface, err)
	}
	for _, p := range dev.Peers {
		if p.PublicKey == h.peer {
			if p.LastHandshakeTime.IsZero() {
				return 0, false, nil
			}
			return time.Since(p.LastHandshakeTime), true, nil
		}
	}
	return 0, false, fmt.Errorf("peer %s disappeared from %s", h.peer, h.iface)
}

// releasePort moves the WireGuard interface to a random port if it currently listens on
// port, returning whether the port was previously held by WireGuard.
func (h *wgHandoff) releasePort(port int) (bool, error) {
	if port == 0 {
		return false, nil
	}
	dev, err := h.cl.Device(h.iface)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", h.iface, err)
	}
	if dev.ListenPort != port {
		return false, nil
	}
	zero := 0 // 0 = let the kernel pick a random port
	if err := h.cl.ConfigureDevice(h.iface, wgtypes.Config{ListenPort: &zero}); err != nil {
		return false, fmt.Errorf("release port %d on %s: %w", port, h.iface, err)
	}
	log.Printf("moved %s off port %d (random port) so the punch socket can use it", h.iface, port)
	return true, nil
}

// restorePort puts WireGuard back onto port if a re-punch attempt fails after reclaiming it.
func (h *wgHandoff) restorePort(port int) {
	if port == 0 {
		return
	}
	if err := h.cl.ConfigureDevice(h.iface, wgtypes.Config{ListenPort: &port}); err != nil {
		log.Printf("wg: failed to restore %s to port %d: %v", h.iface, port, err)
		return
	}
	log.Printf("wg: restored %s listen port %d after failed punch", h.iface, port)
}

const recentHandshakeWindow = 2*time.Minute + 15*time.Second

// apply must be called right after the punch socket has been closed. One netlink message
// sets the listen port, the peer endpoint and the keepalive.
func (h *wgHandoff) apply(ctx context.Context, port int, peerStr string, punchedAt time.Time) (*handoffStats, error) {
	ap, err := netip.ParseAddrPort(peerStr)
	if err != nil {
		return nil, err
	}
	ep := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	ka := h.keepalive

	var prevHandshake time.Time
	if dev, err := h.cl.Device(h.iface); err == nil {
		for _, p := range dev.Peers {
			if p.PublicKey == h.peer {
				prevHandshake = p.LastHandshakeTime
				break
			}
		}
	}

	err = h.cl.ConfigureDevice(h.iface, wgtypes.Config{
		ListenPort: &port,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   h.peer,
			UpdateOnly:                  true,
			Endpoint:                    ep,
			PersistentKeepaliveInterval: &ka,
		}},
	})
	st := &handoffStats{Iface: h.iface, HandoffMs: ms(time.Since(punchedAt)), HandshakeMs: -1}
	if err != nil {
		return st, fmt.Errorf("configure %s: %w", h.iface, err)
	}
	log.Printf("wg: %s now on port %d, endpoint %s, %.3f ms after punch", h.iface, port, ep, st.HandoffMs)

	deadline := time.Now().Add(h.wait)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		dev, err := h.cl.Device(h.iface)
		if err != nil {
			return st, fmt.Errorf("read %s: %w", h.iface, err)
		}
		for _, p := range dev.Peers {
			if p.PublicKey == h.peer && !p.LastHandshakeTime.IsZero() && p.LastHandshakeTime.After(prevHandshake) {
				d := p.LastHandshakeTime.Sub(punchedAt)
				if d < 0 {
					// Kernel LastHandshakeTime has whole-second resolution and may
					// truncate below punchedAt when both fall within the same second.
					d = time.Since(punchedAt)
				}
				st.HandshakeMs = ms(d)
				st.OK = true
				log.Printf("wg: handshake completed %.1f ms after punch", st.HandshakeMs)
				return st, nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	if age, ok, err := h.handshakeAge(); err == nil && ok && age < recentHandshakeWindow {
		st.OK = true
		log.Printf("wg: no new handshake within %s, but peer had a handshake %.1fs ago (< %s); treating as ok",
			h.wait, age.Seconds(), recentHandshakeWindow)
		return st, nil
	}

	log.Printf("wg: no new handshake within %s", h.wait)
	return st, nil
}
