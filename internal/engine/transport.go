package engine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/fernjager/qvole/internal/util"
)

const (
	// Protocol 0.3 moves SPAKE2 and the TLS certificates from P-256 to
	// P-384 and requires the hybrid post-quantum TLS key exchange. It is
	// intentionally wire-breaking, like 0.2 (which bound both certificate
	// fingerprints into the SPAKE2 session key and confirm HMAC).
	ProtocolVersion                       = "0.3"
	defaultKeepAlivePeriod                = 5 * time.Second
	defaultMaxIdleTimeout                 = 2 * time.Minute
	defaultHandshakeIdleTimeout           = 30 * time.Second
	defaultMaxIncomingStreams             = 100
	defaultForwardMaxStreams              = 200
	defaultInitialStreamWindow            = 1 * 1024 * 1024
	defaultInitialConnectionReceiveWindow = 4 * 1024 * 1024
	alpnProtocol                          = "qvole-v" + ProtocolVersion
	cancelErrorCode                       = 1
)

func baseTLSConfig(cert tls.Certificate, peerFingerprint []byte, clientAuth tls.ClientAuthType) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Require the hybrid post-quantum key exchange (X25519 + ML-KEM-768)
		// so recorded traffic stays confidential against a future quantum
		// adversary. qvole only talks to qvole, so there is no classical
		// fallback: a peer that cannot do X25519MLKEM768 fails the handshake
		// rather than silently downgrading.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		// VerifyPeerCertificate is not invoked for resumed TLS sessions, so a
		// session ticket could bypass the pinned-fingerprint check if a config
		// were ever reused (or a caller supplied a ClientSessionCache). qvole
		// creates a fresh config and ephemeral certificates per connection and
		// has no use for resumption, so disable tickets outright.
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{cert},
		InsecureSkipVerify:     true,
		ClientAuth:             clientAuth,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("no peer certificate")
			}
			h := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(h[:], peerFingerprint) != 1 {
				return fmt.Errorf("peer certificate fingerprint mismatch")
			}
			return nil
		},
		NextProtos: []string{alpnProtocol},
	}
}

// ServerTLSConfig returns a TLS 1.3 server config that pins the peer certificate
// to the given SHA-256 fingerprint using VerifyPeerCertificate.
func ServerTLSConfig(cert tls.Certificate, peerFingerprint []byte) *tls.Config {
	return baseTLSConfig(cert, peerFingerprint, tls.RequireAnyClientCert)
}

// ClientTLSConfig returns a TLS 1.3 client config that pins the peer certificate
// to the given SHA-256 fingerprint using VerifyPeerCertificate.
func ClientTLSConfig(cert tls.Certificate, peerFingerprint []byte) *tls.Config {
	return baseTLSConfig(cert, peerFingerprint, tls.NoClientCert)
}

// QUICConfig returns a quic.Config tuned for bulk data transfer, with max streams,
// keepalive, and idle/handshake timeouts overridden from environment variables.
func QUICConfig() *quic.Config {
	return QUICConfigWithOverrides(PeerConfig{})
}

// QUICConfigWithOverrides returns a quic.Config with values taken from cfg when
// non-zero, falling back to environment variables or built-in defaults.
func QUICConfigWithOverrides(cfg PeerConfig) *quic.Config {
	return &quic.Config{
		MaxIncomingStreams: int64(resolveInt(cfg.MaxStreams, "QVOLE_MAX_STREAMS", defaultMaxIncomingStreams)),
		// quic-go treats 0 as "use the default" (100); a negative value
		// forbids incoming unidirectional streams entirely.
		MaxIncomingUniStreams:          -1,
		KeepAlivePeriod:                resolveDur(cfg.KeepAlivePeriod, "QVOLE_KEEPALIVE_MS", defaultKeepAlivePeriod),
		MaxIdleTimeout:                 resolveDur(cfg.IdleTimeout, "QVOLE_IDLE_TIMEOUT_MS", defaultMaxIdleTimeout),
		HandshakeIdleTimeout:           resolveDur(cfg.HandshakeTimeout, "QVOLE_HANDSHAKE_TIMEOUT_MS", defaultHandshakeIdleTimeout),
		InitialStreamReceiveWindow:     uint64(util.EnvInt("QVOLE_INITIAL_STREAM_WINDOW", defaultInitialStreamWindow)),
		InitialConnectionReceiveWindow: uint64(util.EnvInt("QVOLE_INITIAL_CONNECTION_WINDOW", defaultInitialConnectionReceiveWindow)),
	}
}

func resolveInt(val int, envName string, def int) int {
	if val > 0 {
		return val
	}
	return util.EnvInt(envName, def)
}

// GetForwardMaxStreams returns the maximum number of concurrent forward streams,
// configurable via QVOLE_FORWARD_MAX_STREAMS. An optional override value can be
// passed (from PeerConfig.ForwardMaxStreams); a non-zero override takes precedence.
func GetForwardMaxStreams(override ...int) int {
	if len(override) > 0 && override[0] > 0 {
		return override[0]
	}
	return util.EnvInt("QVOLE_FORWARD_MAX_STREAMS", defaultForwardMaxStreams)
}

func closeOnCancel(ctx context.Context, conn *quic.Conn) {
	go func() {
		select {
		case <-ctx.Done():
			conn.CloseWithError(cancelErrorCode, "canceled")
		case <-conn.Context().Done():
		}
	}()
}
