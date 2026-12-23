# qvole Go Library

> Encrypted peer-to-peer connections over QUIC, through NATs.
> Share a code, get a `net.Conn`.

```go
import "github.com/fernjager/qvole"
```

## Quick Start

### 1. Bidirectional pipe

```go
// Peer A: dial and write
conn, err := qvole.Dial(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("relay.qvole.dev:9009"),
)
conn.Write([]byte("hello from A\n"))
var buf [1024]byte
n, _ := conn.Read(buf[:])
fmt.Print(string(buf[:n]))
conn.Close()

// Peer B: accept and respond
conn, err := qvole.Accept(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("relay.qvole.dev:9009"),
)
var buf [1024]byte
n, _ := conn.Read(buf[:])
conn.Write([]byte("hello back from B\n"))
conn.Close()
```

### 2. Remote command execution

```go
// Side that runs the command
err := qvole.Exec(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("relay.qvole.dev:9009"),
    qvole.WithCommand("uptime"),
    qvole.WithCmdMode(true),
)

// Side that sees the output (bridges to stdin/stdout)
err := qvole.Exec(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("relay.qvole.dev:9009"),
    qvole.WithCmdMode(false),
)
```

### 3. Port forwarding (tunnel)

```go
// Peer with the service: expose port 8080
err := qvole.Tunnel(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("relay.qvole.dev:9009"),
    qvole.WithRemoteTunnel("8080:localhost:80"),
)

// Peer consuming the service: allowlist the listen address the peer's -R opens
err := qvole.Tunnel(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("relay.qvole.dev:9009"),
    qvole.WithAllowListen("127.0.0.1:8080"),
)
// Now localhost:8080 reaches the peer's port 80
```

## Connection

### Dial / Accept

The simplest API: one side calls `Dial`, the other calls `Accept`. Both return a
`net.Conn` that supports `Read`, `Write`, `Close`, and deadline methods.

```go
func Dial(ctx context.Context, opts ...Option) (net.Conn, error)
func Accept(ctx context.Context, opts ...Option) (net.Conn, error)
```

`Dial` opens a QUIC stream after the handshake. `Accept` waits for the peer to
open one. Both internally handle SPAKE2 key exchange, UDP hole punching, and
QUIC connection setup.

### Connect

For users who need multiple streams (e.g. multiplexed protocols), `Connect`
returns the raw `*quic.Conn`:

```go
func Connect(ctx context.Context, opts ...Option) (*quic.Conn, bool, error)
```

The `bool` indicates whether this peer is the QUIC server (determined
lexicographically from the SPAKE2 public points).

### Exec

```go
func Exec(ctx context.Context, opts ...Option) error
```

When `WithCmdMode(true)`, opens a QUIC stream, runs the command locally, and
bridges its stdin/stdout over the stream. Exit code is propagated. When
`WithCmdMode(false)`, accepts a stream and bridges it to stdin/stdout.

### Tunnel

```go
func Tunnel(ctx context.Context, opts ...Option) error
```

Exchanges port-forwarding rules with the peer and sets up TCP listeners and
stream acceptors. Each TCP connection gets its own QUIC stream. Supports local
(`-L`) and remote (`-R`) forwarding via `WithLocalTunnel` and
`WithRemoteTunnel`.

## Options

Options are passed as variadic `Option` functions:

```go
conn, err := qvole.Dial(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("relay.qvole.dev:9009"),
    qvole.WithPunchTimeout(5*time.Second),
)
```

### Required

| Option | Description |
|---|---|
| `WithCode(code string)` | Shared secret (8-256 chars) |
| `WithRelay(addr string)` | Relay server address (e.g. `relay.qvole.dev:9009`) |

### Connection

| Option | Default | Description |
|---|---|---|
| `WithPunchTimeout(d Duration)` | 10s | Max time for UDP hole punching (overrides `QVOLE_PUNCH_TIMEOUT_MS` env var) |
| `WithExchangeDeadline(d Duration)` | 90s | Max time for SPAKE2 exchange (overrides `QVOLE_EXCHANGE_DEADLINE_MS` env var) |
| `WithKeepAlive(d Duration)` | 5s | QUIC keepalive interval (overrides `QVOLE_KEEPALIVE_MS` env var) |
| `WithIdleTimeout(d Duration)` | 2min | QUIC idle timeout (overrides `QVOLE_IDLE_TIMEOUT_MS` env var) |
| `WithHandshakeTimeout(d Duration)` | 30s | QUIC handshake timeout (overrides `QVOLE_HANDSHAKE_TIMEOUT_MS` env var) |
| `WithMaxStreams(n int)` | 100 | Max incoming bidirectional streams (overrides `QVOLE_MAX_STREAMS` env var) |
| `WithForwardMaxStreams(n int)` | 200 | Max concurrent tunnel streams (overrides `QVOLE_FORWARD_MAX_STREAMS` env var) |
| `WithStreamIdleTimeout(d Duration)` | 0 | Inactivity window before a silent forwarded tunnel stream is reaped; `0` disables the per-stream cap (default). Refreshed on traffic, so active transfers are never cut (overrides `QVOLE_STREAM_IDLE_TIMEOUT_MS`) |

### Exec

| Option | Description |
|---|---|
| `WithCommand(cmd string)` | Command to run (required with `WithCmdMode(true)`) |
| `WithCmdMode(b bool)` | `true` = this side runs the command; `false` = bridges to stdin/stdout |

### Tunnel

| Option | Description |
|---|---|
| `WithLocalTunnel(spec string)` | Local port forward, e.g. `"8080:localhost:80"` |
| `WithRemoteTunnel(spec string)` | Remote port forward, same format |
| `WithAllowListen(addrPort string)` | Allowlist an addr:port the peer may ask this side to listen on (peer's `-R`). Repeatable |
| `WithAllowForward(addrPort string)` | Allowlist an addr:port the peer may reach through this side (peer's `-L`). Repeatable |
| `WithAllowAll(b bool)` | Accept every peer request without matching (not safe) |

Tunnel specs use the format `[laddr:]lport:raddr:rport` for `-L` and
`[raddr:]rport:laddr:lport` for `-R`. If the listen address is omitted, it
defaults to `127.0.0.1`. IPv6 addresses must be bracketed.

Without any `WithAllow*` option, no peer tunnel requests are accepted: your
`-L` requests need the peer's `WithAllowForward`, and your `-R` requests need
the peer's `WithAllowListen`.

## Utilities

```go
func GenerateCode() (string, error)
```
Generates a human-readable code like `"0000-word-word-word"`.

```go
func Nameplate(code string) string
```
Derives a room identifier from a code (4-digit prefix for generated codes, 8 hex
chars for user codes). For user codes it runs the full PBKDF2 derivation, so it
is slow (a few hundred milliseconds); avoid calling it in a loop. The result for
user codes differs from qvole 0.3 and earlier.

```go
func ParseTunnelRequest(spec, typ string) (*TunnelRequest, error)
```
Parses a tunnel spec string.

```go
type TunnelRequest struct {
    Type       string // "L" or "R"
    ListenAddr string
    TargetAddr string
}
```

```go
var BufferPool *sync.Pool   // 32 KB reusable byte buffers
func PutBuffer(buf []byte)
```

## Stats

Throughput statistics are tracked internally. Enable periodic logging by setting the
`QVOLE_STATS_MS` environment variable to the reporting interval in milliseconds.

```go
// Stats are logged automatically when QVOLE_STATS_MS is set.
// The StatsTracker type is internal and not part of the public API.
```

## Running your own relay

```go
import "github.com/fernjager/qvole/relay"

// Start a relay server
go relay.RunRelay(ctx, ":9009")

// Connect through it
conn, err := qvole.Dial(ctx,
    qvole.WithCode("my-secret"),
    qvole.WithRelay("localhost:9009"),
)
```

## Security

- All traffic encrypted via SPAKE2 PAKE + TLS 1.3 with certificate pinning.
- Relay is untrusted: sees only opaque hex blobs, cannot derive session keys.
- Forward secrecy for peer metadata (addresses, certificate fingerprints).
- See [PROTOCOL.md](./docs/PROTOCOL.md) for the full wire protocol.
