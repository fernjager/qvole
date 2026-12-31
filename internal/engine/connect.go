package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/fernjager/qvole/internal/util"
	"github.com/fernjager/qvole/spake2"
)

// PeerConfig holds optional overrides for connection parameters.
// Zero-value fields fall back to environment variables or built-in defaults.
type PeerConfig struct {
	PunchTimeout      time.Duration
	ExchangeDeadline  time.Duration
	Spake2Resend      time.Duration
	ConfirmResend     time.Duration
	ReadDeadline      time.Duration
	RegInterval       time.Duration
	MaxStreams        int
	ForwardMaxStreams int // 0 means use env/default
	KeepAlivePeriod   time.Duration
	IdleTimeout       time.Duration
	HandshakeTimeout  time.Duration
}

func (c PeerConfig) punchTimeout() time.Duration {
	return resolveDur(c.PunchTimeout, "QVOLE_PUNCH_TIMEOUT_MS", defaultPunchTimeout)
}
func (c PeerConfig) exchangeDeadline() time.Duration {
	return resolveDur(c.ExchangeDeadline, "QVOLE_EXCHANGE_DEADLINE_MS", ExchangeDeadline)
}
func (c PeerConfig) spake2Resend() time.Duration {
	return resolveDur(c.Spake2Resend, "QVOLE_SPAKE2_RESEND_MS", spake2ResendInterval)
}
func (c PeerConfig) confirmResend() time.Duration {
	return resolveDur(c.ConfirmResend, "QVOLE_CONFIRM_RESEND_MS", confirmResendInterval)
}
func (c PeerConfig) readDeadline() time.Duration {
	return resolveDur(c.ReadDeadline, "QVOLE_EXCHANGE_READ_DEADLINE_MS", exchangeReadDeadline)
}
func (c PeerConfig) regInterval() time.Duration {
	return resolveDur(c.RegInterval, "QVOLE_REG_INTERVAL_MS", RegInterval)
}
func (c PeerConfig) handshakeTimeout() time.Duration {
	return resolveDur(c.HandshakeTimeout, "QVOLE_HANDSHAKE_TIMEOUT_MS", defaultHandshakeIdleTimeout)
}

func resolveDur(val time.Duration, envName string, def time.Duration) time.Duration {
	if val > 0 {
		return val
	}
	return util.EnvDuration(envName, def)
}

// ConnectPeer establishes a peer-to-peer QUIC connection via SPAKE2 PAKE exchange.
// The SPAKE2 shared secret Z = x*y*G uses fresh ephemeral scalars (x, y) per session,
// providing forward secrecy for metadata (peer address, cert fingerprint). Compromising
// the password later does not reveal past metadata; CDH prevents deriving x*y*G from
// recorded blinded points without the ephemeral private keys.
func ConnectPeer(ctx context.Context, relayAddr string, code string) (*quic.Conn, bool, error) {
	return ConnectPeerWithConfig(ctx, relayAddr, code, PeerConfig{})
}

// ConnectPeerWithConfig is like ConnectPeer but accepts a PeerConfig for tuning.
func ConnectPeerWithConfig(ctx context.Context, relayAddr string, code string, cfg PeerConfig) (*quic.Conn, bool, error) {
	generate := code == ""
	if generate {
		var err error
		code, err = util.GenerateCode()
		if err != nil {
			return nil, false, fmt.Errorf("generate code: %w", err)
		}
		fmt.Fprintf(os.Stderr, codeOutputFmt, code)
	}

	myCert, err := util.GenerateSelfSignedCert(certCommonName)
	if err != nil {
		return nil, false, fmt.Errorf("generate cert: %w", err)
	}
	myFingerprint := util.CertFingerprint(myCert)

	relayUDPAddr, err := net.ResolveUDPAddr("udp", relayAddr)
	if err != nil {
		return nil, false, fmt.Errorf("resolve relay: %w", err)
	}

	// One KDF run yields both the room name and the SPAKE2 password scalar.
	key := spake2.NewPasswordKey(code)
	defer key.Destroy()
	room := util.NameplateForKey(code, key)

	// Use a connected UDP socket for the exchange phase so the kernel
	// filters spoofed packets from non-relay sources on shared networks.
	exchangeConn, err := net.DialUDP("udp", nil, relayUDPAddr)
	if err != nil {
		return nil, false, fmt.Errorf("dial relay: %w", err)
	}

	peerAddrStr, peerFingerprint, isServer, confirmMsg, err := registerAndExchange(ctx, exchangeConn, room, key, myFingerprint, cfg)
	localAddr, ok := exchangeConn.LocalAddr().(*net.UDPAddr)
	exchangeConn.Close()
	if !ok {
		return nil, false, fmt.Errorf("expected *net.UDPAddr, got %T", exchangeConn.LocalAddr())
	}

	if err != nil {
		return nil, false, fmt.Errorf("exchange: %w", err)
	}

	// Re-bind on the same concrete local address for hole punching
	// and QUIC. SO_REUSEADDR avoids EADDRINUSE from the just-closed socket.
	lc := &net.ListenConfig{
		Control: rebindControl,
	}
	pc, err := lc.ListenPacket(ctx, "udp", localAddr.String())
	if err != nil {
		return nil, false, fmt.Errorf("re-bind for QUIC: %w", err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, false, fmt.Errorf("expected *net.UDPConn, got %T", pc)
	}

	// The peer may still be waiting for our confirm: we stop answering the
	// moment its confirm arrives, so if our last confirm was lost the peer
	// would time out. Keep resending it via the relay from the same local
	// port (the relay still sees our registered address) until we connect.
	lingerCtx, lingerCancel := context.WithTimeout(ctx, confirmLingerTimeout)
	defer lingerCancel()
	go lingerConfirm(lingerCtx, udpConn, relayUDPAddr, confirmMsg)

	// Accept only a literal IP:port. The string comes from the peer, so
	// resolving it would let the peer make this side look up, and then send
	// hole-punch/QUIC traffic to, a hostname of its choosing.
	peerAddrPort, err := netip.ParseAddrPort(peerAddrStr)
	if err != nil {
		udpConn.Close()
		return nil, false, fmt.Errorf("resolve peer: %w", err)
	}
	peerUDPAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(peerAddrPort.Addr().Unmap(), peerAddrPort.Port()))
	if peerUDPAddr.IP == nil || peerUDPAddr.Port == 0 ||
		peerUDPAddr.IP.IsUnspecified() || peerUDPAddr.IP.IsMulticast() ||
		peerUDPAddr.IP.Equal(net.IPv4bcast) {
		// The address is supplied by the (untrusted) relay and authenticated
		// only as the peer's claimed address. Reject non-unicast destinations
		// so hole-punch/QUIC traffic cannot be aimed at a broadcast/multicast
		// group.
		udpConn.Close()
		return nil, false, fmt.Errorf("invalid peer address: %q", peerAddrStr)
	}

	role := util.RoleString(isServer)
	util.LogHole.PrintfInfo("Hole punching to %s as %s", util.Bold(peerUDPAddr.String()), role)

	punchTimeout := cfg.punchTimeout()
	punchCtx, cancel := context.WithTimeout(ctx, punchTimeout)
	successCh := startHolePunching(punchCtx, udpConn, peerUDPAddr, relayUDPAddr)
	select {
	case observedAddr := <-successCh:
		if observedAddr == nil {
			util.LogHole.PrintfWarn("Hole punch aborted, falling back to QUIC")
		} else {
			util.LogHole.PrintfSuccess("Hole punch succeeded")
			if observedAddr.IP.Equal(peerUDPAddr.IP) && observedAddr.Port != peerUDPAddr.Port {
				util.LogHole.PrintfInfo("Peer port corrected: %d -> %d", peerUDPAddr.Port, observedAddr.Port)
				peerUDPAddr = observedAddr
			}
		}
	case <-punchCtx.Done():
		util.LogHole.PrintfWarn("Hole punch timed out, falling back to QUIC")
	}
	cancel()
	<-successCh // wait for hole punch goroutines to observe cancellation before clearing deadline
	udpConn.SetReadDeadline(time.Time{})

	helperCtx, helperCancel := context.WithTimeout(ctx, helperTimeout)
	defer helperCancel()
	go func() {
		t := time.NewTicker(helperTickerInterval)
		defer t.Stop()
		for {
			select {
			case <-helperCtx.Done():
				return
			case <-t.C:
				udpConn.WriteTo(keepalivePayload, peerUDPAddr)
			}
		}
	}()

	var conn *quic.Conn
	var ln *quic.Listener
	if isServer {
		ln, err = quic.Listen(udpConn, ServerTLSConfig(myCert, peerFingerprint), QUICConfigWithOverrides(cfg))
		if err != nil {
			udpConn.Close()
			util.LogHole.PrintfError("QUIC listen failed: %v", err)
			return nil, false, fmt.Errorf("listen: %w", err)
		}
		defer ln.Close()
		// Bound the listener wait: a malicious peer (or a reflection attack)
		// can otherwise leave this side blocked in Accept until SIGINT.
		acceptCtx, cancelAccept := context.WithTimeout(ctx, cfg.handshakeTimeout())
		conn, err = ln.Accept(acceptCtx)
		cancelAccept()
		if err != nil {
			udpConn.Close()
			util.LogHole.PrintfError("QUIC accept failed: %v", err)
			return nil, false, fmt.Errorf("accept: %w", err)
		}
	} else {
		conn, err = quic.Dial(ctx, udpConn, peerUDPAddr, ClientTLSConfig(myCert, peerFingerprint), QUICConfigWithOverrides(cfg))
		if err != nil {
			udpConn.Close()
			util.LogHole.PrintfError("QUIC dial to %s failed: %v", peerUDPAddr, err)
			return nil, false, fmt.Errorf("dial: %w", err)
		}
	}

	closeOnCancel(ctx, conn)

	return conn, isServer, nil
}

const (
	ExchangeDeadline     = 90 * time.Second
	RegInterval          = 30 * time.Second
	MaxMetadataSize      = 52
	confirmNonceSize     = 16
	confirmHMACSize      = 32
	EncryptedAddrSize    = 12 + MaxMetadataSize + 16
	ConfirmMinSize       = confirmNonceSize + confirmHMACSize + EncryptedAddrSize
	confirmRandPad       = 32
	ConfirmPayloadSize   = ConfirmMinSize + confirmRandPad
	defaultPunchTimeout  = 10 * time.Second
	confirmLingerTimeout = 10 * time.Second
	confirmLingerPeriod  = 500 * time.Millisecond
	helperTimeout        = 3 * time.Second
	helperTickerInterval = 50 * time.Millisecond
	codeOutputFmt        = "QVOLE_CODE=%s\n"
	certCommonName       = "qvole"
)

var keepalivePayload = []byte{0x01}

// lingerConfirm resends our matching confirm to the relay every
// confirmLingerPeriod until ctx ends, so a peer whose copy was lost can still
// finish the exchange. Duplicates are harmless: a peer that already finished
// has left the room or ignores them.
func lingerConfirm(ctx context.Context, conn *net.UDPConn, relay *net.UDPAddr, msg []byte) {
	if len(msg) == 0 {
		return
	}
	t := time.NewTicker(confirmLingerPeriod)
	defer t.Stop()
	for {
		conn.WriteTo(msg, relay) // best-effort, like the exchange's own sends
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
