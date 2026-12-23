package spake2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

// We use crypto/elliptic instead of crypto/ecdh because SPAKE2 requires
// low-level point operations (addition, subtraction, arbitrary scalar
// multiplication) that crypto/ecdh's high-level API deliberately forbids.
// The ScalarMult wrapper is not fully constant-time; the ephemeral scalars
// used here are single-use per session so the risk is limited to local
// cache-timing attacks.

// Curve is the elliptic curve used for the SPAKE2 exchange (P-384).
//
// Protocol 0.3 moved from P-256 to P-384 after the December 2026 warnings
// about 256-bit elliptic curves (see SECURITY.md).
var Curve = elliptic.P384()

// scalarLen is the fixed big-endian length of a scalar or coordinate.
var scalarLen = (Curve.Params().BitSize + 7) / 8

// wideLen is the number of random or KDF bytes reduced modulo the group
// order: 16 bytes beyond scalarLen keep the modular bias below 2^-128.
const wideLen = 64

// Mx, My are the hash-to-curve preimage of M, a fixed generator for the client side.
var Mx, My *big.Int

// Nx, Ny are the hash-to-curve preimage of N, a fixed generator for the server side.
var Nx, Ny *big.Int

var (
	kdfIterations int = 600000
)

const minKdfIterations = 100_000

func init() {
	Mx, My = HashToCurve(Curve, []byte("qvole-spake2-M-v2"))
	Nx, Ny = HashToCurve(Curve, []byte("qvole-spake2-N-v2"))
	if v := os.Getenv("QVOLE_KDF_ITERATIONS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= minKdfIterations {
			kdfIterations = n
		}
	}
}

// HashToCurve maps a byte seed to a point on curve using hash-and-increment
// with SHA-384, so candidates span the full P-384 field.
func HashToCurve(curve elliptic.Curve, seed []byte) (x, y *big.Int) {
	h := sha512.Sum384(seed)
	counter := uint64(0)
	p := curve.Params().P

	for {
		hasher := sha512.New384()
		hasher.Write(h[:])
		binary.Write(hasher, binary.BigEndian, counter)
		candidate := hasher.Sum(nil)

		x = new(big.Int).SetBytes(candidate)
		x.Mod(x, p)

		if x.Sign() == 0 {
			counter++
			continue
		}

		y = ComputeWeierstrassY(curve, x)
		if y != nil && curve.IsOnCurve(x, y) {
			return x, y
		}
		counter++
	}
}

// ComputeWeierstrassY computes the y-coordinate for a NIST Weierstrass curve
// (a = -3, p ≡ 3 mod 4, which holds for P-384) given x, using
// y = sqrt(x³ - 3x + B) = rhs^((p+1)/4). Returns nil if the point is not on
// the curve.
func ComputeWeierstrassY(curve elliptic.Curve, x *big.Int) *big.Int {
	p := curve.Params().P

	x3 := new(big.Int).Mul(x, x)
	x3.Mod(x3, p)
	x3.Mul(x3, x)
	x3.Mod(x3, p)

	threeX := new(big.Int).Mul(x, big.NewInt(3))
	threeX.Mod(threeX, p)

	rhs := new(big.Int).Sub(x3, threeX)
	rhs.Mod(rhs, p)
	rhs.Add(rhs, curve.Params().B)
	rhs.Mod(rhs, p)

	if rhs.Sign() == 0 {
		return big.NewInt(0)
	}

	exp := new(big.Int).Add(p, big.NewInt(1))
	exp.Div(exp, big.NewInt(4))
	y := new(big.Int).Exp(rhs, exp, p)

	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, p)
	if y2.Cmp(rhs) == 0 {
		return y
	}
	return nil
}

// nameplateInfo is the HKDF label that separates the relay room identifier
// from the SPAKE2 password scalar, which come from the same PBKDF2 output.
const nameplateInfo = "qvole-nameplate-v2"

// roomIDLen is the byte length of a room identifier derived from a code.
const roomIDLen = 4

// PasswordKey holds the values derived from one PBKDF2 run over a password:
// the SPAKE2 password scalar and the relay room identifier. Deriving both from
// the stretched output means the public room identifier cannot be used to test
// password guesses more cheaply than the KDF allows, and a connection still
// pays for the KDF only once.
type PasswordKey struct {
	scalar *big.Int
	roomID [roomIDLen]byte
}

// NewPasswordKey stretches password with PBKDF2-HMAC-SHA512 (one 64-byte block)
// and derives the password scalar and room identifier from it.
//
// The scalar is the output reduced mod N (negligible bias) and is never zero:
// if the initial derivation maps to zero, it retries with a counter appended to
// the input (deterministic, both peers iterate identically). The room
// identifier always comes from the first derivation.
// The iteration count is configurable via QVOLE_KDF_ITERATIONS (default 600000).
// Both peers must use the same iteration count.
func NewPasswordKey(password string) *PasswordKey {
	pwBytes := []byte("qvole-spake2-pw:" + password)
	defer ZeroBytes(pwBytes)
	salt := []byte("qvole-spake2-p384-pw:")
	k := &PasswordKey{}
	for counter := uint64(0); ; counter++ {
		var h []byte
		if counter == 0 {
			h = pbkdf2.Key(pwBytes, salt, kdfIterations, wideLen, sha512.New)
			reader := hkdf.New(sha256.New, h, nil, []byte(nameplateInfo))
			if _, err := io.ReadFull(reader, k.roomID[:]); err != nil {
				// HKDF only fails past 255 hash blocks; four bytes cannot.
				panic("spake2: hkdf room id: " + err.Error())
			}
		} else {
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], counter)
			// Build the counter-appended input in a dedicated allocation:
			// append(pwBytes, ...) would write into pwBytes' backing array
			// if it ever had spare capacity, corrupting the next iteration's
			// input.
			in := make([]byte, 0, len(pwBytes)+len(b))
			in = append(in, pwBytes...)
			in = append(in, b[:]...)
			h = pbkdf2.Key(in, salt, kdfIterations, wideLen, sha512.New)
			ZeroBytes(in)
		}
		s := new(big.Int).SetBytes(h)
		ZeroBytes(h)
		s.Mod(s, Curve.Params().N)
		if s.Sign() != 0 {
			k.scalar = s
			return k
		}
	}
}

// RoomID returns the relay room identifier: 8 lowercase hex characters.
func (k *PasswordKey) RoomID() string {
	return hex.EncodeToString(k.roomID[:])
}

// PasswordToScalar maps a password string to a scalar in [1, N-1]. See
// NewPasswordKey for the derivation.
func PasswordToScalar(password string) *big.Int {
	return NewPasswordKey(password).scalar
}

func generatorScalar(gx, gy *big.Int, scalar *big.Int) (x, y *big.Int) {
	sb := scalarBytes(scalar)
	x, y = Curve.ScalarMult(gx, gy, sb)
	ZeroBytes(sb)
	return
}

// scalarBytes returns a fixed-length scalarLen-byte big-endian representation
// of s, left-padded with zeros. Variable-length big.Int.Bytes() would leak the
// position of the highest non-zero byte through ScalarMult's iteration count;
// using a fixed length closes that timing side channel on secret scalars.
func scalarBytes(s *big.Int) []byte {
	b := s.Bytes()
	if len(b) >= scalarLen {
		return b
	}
	pad := make([]byte, scalarLen)
	copy(pad[scalarLen-len(b):], b)
	return pad
}

// randomScalar returns a uniformly random scalar mod N (wideLen random bytes
// reduced, bias below 2^-128).
func randomScalar() (*big.Int, error) {
	buf := make([]byte, wideLen)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	s := new(big.Int).SetBytes(buf)
	ZeroBytes(buf)
	return s.Mod(s, Curve.Params().N), nil
}

// State holds ephemeral key material for one side of a SPAKE2 PAKE exchange.
// Two independent ephemeral scalars (scalarM, scalarN) are used so that
// subtracting the two blinded points does NOT cancel the ephemeral
// contribution. If a single scalar were reused for both blinded points, an
// observer could compute blindedM - blindedN = pw*(M-N) and verify candidate
// passwords offline; defeating the core PAKE property.
type State struct {
	curve     elliptic.Curve
	pwScalar  *big.Int
	scalarM   *big.Int
	scalarN   *big.Int
	blindedXM *big.Int
	blindedYM *big.Int
	blindedXN *big.Int
	blindedYN *big.Int
}

// NewState creates a new SPAKE2 state, generating two independent ephemeral
// scalars and computing M-based and N-based blinded points
// (rM*G + w*M and rN*G + w*N). The caller determines the protocol role after
// seeing the peer's points and uses the appropriate point via ComputeShared.
func NewState(password string) (*State, error) {
	return NewPasswordKey(password).NewState()
}

// NewState is like the package-level NewState but reuses an already derived
// key instead of running the KDF again. The state gets its own copy of the
// scalar, so State.Destroy does not affect k.
func (k *PasswordKey) NewState() (*State, error) {
	pwScalar := new(big.Int).Set(k.scalar)

	scalarM, err := randomScalar()
	if err != nil {
		return nil, fmt.Errorf("spake2 randM: %w", err)
	}
	scalarN, err := randomScalar()
	if err != nil {
		return nil, fmt.Errorf("spake2 randN: %w", err)
	}
	return newStateFromScalars(Curve, pwScalar, scalarM, scalarN), nil
}

// newStateFromScalars builds the blinded points from reduced ephemeral
// scalars. Split out so tests can pin golden vectors shared with other
// implementations.
func newStateFromScalars(curve elliptic.Curve, pwScalar, scalarM, scalarN *big.Int) *State {
	privM := scalarBytes(scalarM)
	privN := scalarBytes(scalarN)
	pubMX, pubMY := curve.ScalarBaseMult(privM)
	pubNX, pubNY := curve.ScalarBaseMult(privN)
	ZeroBytes(privM)
	ZeroBytes(privN)

	bxm, bym := generatorScalar(Mx, My, pwScalar)
	blindedXM, blindedYM := curve.Add(pubMX, pubMY, bxm, bym)

	bxn, byn := generatorScalar(Nx, Ny, pwScalar)
	blindedXN, blindedYN := curve.Add(pubNX, pubNY, bxn, byn)

	return &State{
		curve:     curve,
		pwScalar:  pwScalar,
		scalarM:   scalarM,
		scalarN:   scalarN,
		blindedXM: blindedXM,
		blindedYM: blindedYM,
		blindedXN: blindedXN,
		blindedYN: blindedYN,
	}
}

// BlindedBytesM returns the marshalled M-based blinded public point.
func (s *State) BlindedBytesM() []byte {
	return elliptic.Marshal(s.curve, s.blindedXM, s.blindedYM)
}

// BlindedBytesN returns the marshalled N-based blinded public point.
func (s *State) BlindedBytesN() []byte {
	return elliptic.Marshal(s.curve, s.blindedXN, s.blindedYN)
}

// ZeroBytes zeroes every byte in b. Use //go:noinline to prevent the compiler
// from optimizing away the write.
//
//go:noinline
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Destroy attempts to zero the password scalar. See State.Destroy for the
// limits of zeroing a big.Int.
func (k *PasswordKey) Destroy() {
	k.scalar.SetInt64(0)
}

// Destroy attempts to zero sensitive big.Int fields.
// SetInt64(0) replaces the internal representation but does not guarantee
// wiping the old nat backing array; Go provides no safe mechanism for that.
// The critical source byte buffers are zeroed explicitly where they are created.
func (s *State) Destroy() {
	if s.pwScalar != nil {
		s.pwScalar.SetInt64(0)
	}
	if s.scalarM != nil {
		s.scalarM.SetInt64(0)
	}
	if s.scalarN != nil {
		s.scalarN.SetInt64(0)
	}
	if s.blindedXM != nil {
		s.blindedXM.SetInt64(0)
	}
	if s.blindedYM != nil {
		s.blindedYM.SetInt64(0)
	}
	if s.blindedXN != nil {
		s.blindedXN.SetInt64(0)
	}
	if s.blindedYN != nil {
		s.blindedYN.SetInt64(0)
	}
}

// ComputeShared completes the SPAKE2 exchange using the correct generator.
// peerUsedM indicates whether the peer blinded with generator M (true) or N (false).
// Returns a scalarLen-byte (48 for P-384) padded shared secret from the
// x-coordinate.
func (s *State) ComputeShared(peerBlindedBytes []byte, peerUsedM bool) ([]byte, error) {
	peerBlindedX, peerBlindedY := elliptic.Unmarshal(s.curve, peerBlindedBytes)
	if peerBlindedX == nil {
		return nil, fmt.Errorf("invalid peer spake2 point")
	}
	if !s.curve.IsOnCurve(peerBlindedX, peerBlindedY) {
		return nil, fmt.Errorf("peer spake2 point not on curve")
	}

	var pwx, pwy *big.Int
	var pwSB []byte
	if peerUsedM {
		pwSB = scalarBytes(s.pwScalar)
		pwx, pwy = s.curve.ScalarMult(Mx, My, pwSB)
	} else {
		pwSB = scalarBytes(s.pwScalar)
		pwx, pwy = s.curve.ScalarMult(Nx, Ny, pwSB)
	}
	ZeroBytes(pwSB)
	pwyNeg := new(big.Int).Sub(s.curve.Params().P, pwy)
	unblindedX, unblindedY := s.curve.Add(peerBlindedX, peerBlindedY, pwx, pwyNeg)

	if unblindedX.Sign() == 0 && unblindedY.Sign() == 0 {
		return nil, fmt.Errorf("spake2: unblinded point is identity")
	}

	// If peer blinded with M, I am the server using my N path (scalarN).
	// If peer blinded with N, I am the client using my M path (scalarM).
	myScalar := s.scalarN
	if !peerUsedM {
		myScalar = s.scalarM
	}
	mySB := scalarBytes(myScalar)
	sharedX, _ := s.curve.ScalarMult(unblindedX, unblindedY, mySB)
	ZeroBytes(mySB)
	if sharedX.Sign() == 0 {
		return nil, fmt.Errorf("spake2: shared x-coordinate is zero")
	}

	shared := sharedX.Bytes()
	if len(shared) < scalarLen {
		pad := make([]byte, scalarLen)
		copy(pad[scalarLen-len(shared):], shared)
		shared = pad
	}
	return shared, nil
}

// SessionAAD returns the lexicographically-ordered concatenation of two public points.
// Operates on public data; variable-time comparison is safe. Returns a fresh
// allocation so callers' slices are not mutated.
func SessionAAD(myPoint, peerPoint []byte) []byte {
	a, b := myPoint, peerPoint
	if string(a) > string(b) {
		a, b = b, a
	}
	out := make([]byte, len(a)+len(b))
	copy(out, a)
	copy(out[len(a):], b)
	return out
}

func aadWithGenerators(myPoint, peerPoint []byte) []byte {
	aad := SessionAAD(myPoint, peerPoint)
	genBytes := elliptic.Marshal(Curve, Nx, Ny)
	return append(aad, genBytes...)
}

// DeriveSessionKey derives a 32-byte confirm HMAC key and a 32-byte AES-256-GCM
// encryption key from the SPAKE2 shared secret using HKDF.
//
// Both peers' certificate fingerprints are bound into the HKDF salt (in sorted
// order, so both sides agree). Without this, the SPAKE2 payload's fingerprint
// field would be unauthenticated and an active relay could substitute it.
func DeriveSessionKey(sharedSecret, myPoint, peerPoint, myFingerprint, peerFingerprint []byte) (confirmKey, encKey []byte, err error) {
	if len(myFingerprint) != sha256.Size || len(peerFingerprint) != sha256.Size {
		return nil, nil, fmt.Errorf("spake2: certificate fingerprints must be %d bytes", sha256.Size)
	}
	if bytes.Equal(myFingerprint, peerFingerprint) {
		return nil, nil, fmt.Errorf("spake2: reflected certificate fingerprint")
	}
	aad := aadWithGenerators(myPoint, peerPoint)
	fpA, fpB := myFingerprint, peerFingerprint
	if bytes.Compare(fpA, fpB) > 0 {
		fpA, fpB = fpB, fpA
	}
	aad = append(aad, []byte("qvole-spake2-fingerprints")...)
	aad = append(aad, fpA...)
	aad = append(aad, fpB...)
	salt := sha256.Sum256(aad)
	reader := hkdf.New(sha256.New, sharedSecret, salt[:], []byte("qvole-spake2-session"))
	key := make([]byte, 64) // 32 for confirm HMAC, 32 for AES-256-GCM
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, nil, fmt.Errorf("hkdf read: %w", err)
	}
	return key[:32], key[32:], nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptMetadata encrypts data with AES-256-GCM using key and aad for authentication.
func EncryptMetadata(key, aad, data []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, data, aad), nil
}

// DecryptMetadata decrypts data with AES-256-GCM using key and aad for authentication.
func DecryptMetadata(key, aad, ciphertext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, actualCiphertext := ciphertext[:ns], ciphertext[ns:]
	return gcm.Open(nil, nonce, actualCiphertext, aad)
}

// ComputeConfirm computes an HMAC-SHA-256 over the ordered public points, the N
// generator, the sender's certificate fingerprint, the receiver's certificate
// fingerprint, a nonce, and a domain separation string. Binding both
// fingerprints (and their direction) is what authenticates the TLS pin: a
// relay that substitutes a fingerprint in the SPAKE2 payload makes the HMAC
// check fail.
//
// The sender calls it with (myFingerprint, peerFingerprint); a verifier calls
// it with (peerFingerprint, myFingerprint), because it is checking the peer's
// confirm.
func ComputeConfirm(sessionKey, myPoint, peerPoint, nonce, senderFingerprint, receiverFingerprint []byte) ([]byte, error) {
	if len(nonce) < 1 {
		return nil, fmt.Errorf("spake2: confirm nonce must be non-empty")
	}
	if len(senderFingerprint) != sha256.Size || len(receiverFingerprint) != sha256.Size {
		return nil, fmt.Errorf("spake2: certificate fingerprints must be %d bytes", sha256.Size)
	}
	if bytes.Equal(senderFingerprint, receiverFingerprint) {
		return nil, fmt.Errorf("spake2: reflected certificate fingerprint")
	}
	mac := hmac.New(sha256.New, sessionKey)
	a, b := myPoint, peerPoint
	if string(a) > string(b) { // public data; variable-time is safe
		a, b = b, a
	}
	mac.Write(a)
	mac.Write(b)
	genBytes := elliptic.Marshal(Curve, Nx, Ny)
	mac.Write(genBytes)
	mac.Write([]byte("qvole-spake2-confirm-sender"))
	mac.Write(senderFingerprint)
	mac.Write([]byte("qvole-spake2-confirm-receiver"))
	mac.Write(receiverFingerprint)
	mac.Write(nonce)
	mac.Write([]byte("qvole-spake2-confirm"))
	return mac.Sum(nil), nil
}

// VerifyConfirm checks that peerConfirm matches the expected HMAC computed with
// ComputeConfirm using constant-time comparison.
//
// myFingerprint is this side's certificate fingerprint and peerFingerprint is
// the fingerprint claimed in the peer's SPAKE2 payload. The peer's confirm must
// have been computed in the opposite direction: sender=peer, receiver=self.
func VerifyConfirm(sessionKey, myPoint, peerPoint, nonce, myFingerprint, peerFingerprint, peerConfirm []byte) bool {
	expected, err := ComputeConfirm(sessionKey, myPoint, peerPoint, nonce, peerFingerprint, myFingerprint)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(expected, peerConfirm) == 1
}
