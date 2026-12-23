package spake2

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

var testFingerprint = []byte{
	0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89,
	0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89,
	0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89,
	0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89,
}

var testFingerprintB = []byte{
	0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
	0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
	0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
	0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
}

func TestSPAKE2_PasswordToScalar_Deterministic(t *testing.T) {
	s1 := PasswordToScalar("test-password")
	s2 := PasswordToScalar("test-password")
	if s1.Cmp(s2) != 0 {
		t.Fatal("PasswordToScalar not deterministic")
	}
}

func TestSPAKE2_PasswordToScalar_DifferentInputs(t *testing.T) {
	s1 := PasswordToScalar("password-a")
	s2 := PasswordToScalar("password-b")
	if s1.Cmp(s2) == 0 {
		t.Fatal("different passwords produced same scalar")
	}
}

func TestSPAKE2_PasswordToScalar_NotZero(t *testing.T) {
	s := PasswordToScalar("")
	if s.Sign() == 0 {
		t.Fatal("empty password produced zero scalar")
	}
}

func TestSPAKE2_HashToCurve_Deterministic(t *testing.T) {
	seed := []byte("qvole-spake2-M-v2")
	x1, y1 := HashToCurve(Curve, seed)
	x2, y2 := HashToCurve(Curve, seed)
	if x1.Cmp(x2) != 0 || y1.Cmp(y2) != 0 {
		t.Fatal("HashToCurve not deterministic")
	}
}

func TestSPAKE2_HashToCurve_OnCurve(t *testing.T) {
	x, y := HashToCurve(Curve, []byte("qvole-spake2-M-v2"))
	if !Curve.IsOnCurve(x, y) {
		t.Fatal("HashToCurve result not on P-256")
	}
}

func exchangeTest(alice, bob *State) ([]byte, []byte, error) {
	aliceM := alice.BlindedBytesM()
	bobM := bob.BlindedBytesM()
	aliceN := alice.BlindedBytesN()
	bobN := bob.BlindedBytesN()

	aliceIsServer := string(aliceM) > string(bobM)

	var aliceShared, bobShared []byte
	var aliceErr, bobErr error
	if aliceIsServer {
		aliceShared, aliceErr = alice.ComputeShared(bobM, true)
		bobShared, bobErr = bob.ComputeShared(aliceN, false)
	} else {
		aliceShared, aliceErr = alice.ComputeShared(bobN, false)
		bobShared, bobErr = bob.ComputeShared(aliceM, true)
	}
	if aliceErr != nil {
		return nil, nil, aliceErr
	}
	if bobErr != nil {
		return nil, nil, bobErr
	}
	return aliceShared, bobShared, nil
}

func TestSPAKE2_State_RoundTrip(t *testing.T) {
	password := "sekret"
	alice, err := NewState(password)
	if err != nil {
		t.Fatalf("alice state: %v", err)
	}
	bob, err := NewState(password)
	if err != nil {
		t.Fatalf("bob state: %v", err)
	}

	aliceShared, bobShared, err := exchangeTest(alice, bob)
	if err != nil {
		t.Fatalf("compute shared: %v", err)
	}

	if string(aliceShared) != string(bobShared) {
		t.Fatal("shared secrets do not match")
	}
	if len(aliceShared) != 48 {
		t.Fatalf("shared secret length %d, want 48", len(aliceShared))
	}
}

func TestSPAKE2_WrongPassword(t *testing.T) {
	alice, err := NewState("correct-password")
	if err != nil {
		t.Fatalf("alice state: %v", err)
	}
	bob, err := NewState("wrong-password")
	if err != nil {
		t.Fatalf("bob state: %v", err)
	}

	aliceShared, bobShared, err := exchangeTest(alice, bob)
	if err != nil {
		return
	}

	if string(aliceShared) == string(bobShared) {
		t.Fatal("shared secrets matched despite different passwords")
	}
}

func TestSPAKE2_DeriveSessionKey_Deterministic(t *testing.T) {
	shared := make([]byte, 32)
	rand.Read(shared)
	myPoint := []byte("test-my-point-32bytes!")
	peerPoint := []byte("test-peer-point-32bytes")

	cK1, eK1, err := DeriveSessionKey(shared, myPoint, peerPoint, testFingerprint, testFingerprintB)
	if err != nil {
		t.Fatalf("derive key 1: %v", err)
	}
	cK2, eK2, err := DeriveSessionKey(shared, myPoint, peerPoint, testFingerprint, testFingerprintB)
	if err != nil {
		t.Fatalf("derive key 2: %v", err)
	}
	if string(cK1) != string(cK2) || string(eK1) != string(eK2) {
		t.Fatal("DeriveSessionKey not deterministic")
	}
	if len(cK1) != 32 || len(eK1) != 32 {
		t.Fatalf("sub-key length %d, want 32", len(cK1))
	}
}

func TestSPAKE2_EncryptDecrypt(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	plaintext := []byte("192.168.1.1:9000")
	aad := []byte("additional-authenticated-data")

	ciphertext, err := EncryptMetadata(key, aad, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	decrypted, err := DecryptMetadata(key, aad, ciphertext)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Fatal("decrypted text does not match original")
	}
}

func TestSPAKE2_EncryptDecrypt_WrongKey(t *testing.T) {
	key1, key2 := make([]byte, 32), make([]byte, 32)
	rand.Read(key1)
	rand.Read(key2)

	plaintext := []byte("10.0.0.1:1234")
	aad := []byte("aad-data")

	ciphertext, err := EncryptMetadata(key1, aad, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if _, err := DecryptMetadata(key2, aad, ciphertext); err == nil {
		t.Fatal("expected error decrypting with wrong key")
	}
}

func TestSPAKE2_EncryptDecrypt_WrongAAD(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	plaintext := []byte("10.0.0.1:1234")
	aad1 := []byte("correct-aad")
	aad2 := []byte("tampered-aad")

	ciphertext, err := EncryptMetadata(key, aad1, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if _, err := DecryptMetadata(key, aad2, ciphertext); err == nil {
		t.Fatal("expected error decrypting with wrong AAD")
	}
}

func TestSPAKE2_EncryptWithNonce(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	plaintext := []byte("consistent-data")
	aad := []byte("aad")

	c1, err := EncryptMetadata(key, aad, plaintext)
	if err != nil {
		t.Fatalf("encrypt 1: %v", err)
	}
	c2, err := EncryptMetadata(key, aad, plaintext)
	if err != nil {
		t.Fatalf("encrypt 2: %v", err)
	}

	if hex.EncodeToString(c1) == hex.EncodeToString(c2) {
		t.Fatal("encrypted outputs are identical; nonce may not be random")
	}
}

func TestSPAKE2_DecryptInvalidCiphertext(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	if _, err := DecryptMetadata(key, nil, []byte("too-short")); err == nil {
		t.Fatal("expected error decrypting too-short ciphertext")
	}
}

func TestSPAKE2_Confirm_Deterministic(t *testing.T) {
	sessionKey := make([]byte, 32)
	rand.Read(sessionKey)
	myPoint := []byte("point-a")
	peerPoint := []byte("point-b")
	nonce := []byte("0123456789abcdef")

	c1, _ := ComputeConfirm(sessionKey, myPoint, peerPoint, nonce, testFingerprint, testFingerprintB)
	c2, _ := ComputeConfirm(sessionKey, myPoint, peerPoint, nonce, testFingerprint, testFingerprintB)
	if string(c1) != string(c2) {
		t.Fatal("ComputeConfirm not deterministic")
	}
}

func TestSPAKE2_Confirm_Ordering(t *testing.T) {
	sessionKey := make([]byte, 32)
	rand.Read(sessionKey)
	a := []byte("aaaa")
	b := []byte("bbbb")
	nonce := []byte("0123456789abcdef")

	cAB, _ := ComputeConfirm(sessionKey, a, b, nonce, testFingerprint, testFingerprintB)
	cSwap, _ := ComputeConfirm(sessionKey, b, a, nonce, testFingerprint, testFingerprintB)
	if string(cAB) != string(cSwap) {
		t.Fatal("ComputeConfirm should sort points, order must not matter")
	}
}

func TestSPAKE2_Confirm_Verify(t *testing.T) {
	sessionKey := make([]byte, 32)
	rand.Read(sessionKey)
	myPoint := []byte("my-point")
	peerPoint := []byte("peer-point")
	nonce := []byte("0123456789abcdef")

	confirm, _ := ComputeConfirm(sessionKey, myPoint, peerPoint, nonce, testFingerprint, testFingerprintB)
	if !VerifyConfirm(sessionKey, myPoint, peerPoint, nonce, testFingerprintB, testFingerprint, confirm) {
		t.Fatal("VerifyConfirm returned false for correct confirm")
	}
}

func TestSPAKE2_Confirm_WrongKey(t *testing.T) {
	key1, key2 := make([]byte, 32), make([]byte, 32)
	rand.Read(key1)
	rand.Read(key2)
	nonce := []byte("0123456789abcdef")

	confirm, _ := ComputeConfirm(key1, []byte("a"), []byte("b"), nonce, testFingerprint, testFingerprintB)
	if VerifyConfirm(key2, []byte("a"), []byte("b"), nonce, testFingerprintB, testFingerprint, confirm) {
		t.Fatal("VerifyConfirm returned true with wrong key")
	}
}

func TestSPAKE2_Confirm_WrongNonce(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	correctNonce := []byte("0123456789abcdef")
	wrongNonce := []byte("fedcba9876543210")

	confirm, _ := ComputeConfirm(key, []byte("a"), []byte("b"), correctNonce, testFingerprint, testFingerprintB)
	if VerifyConfirm(key, []byte("a"), []byte("b"), wrongNonce, testFingerprintB, testFingerprint, confirm) {
		t.Fatal("VerifyConfirm returned true with wrong nonce")
	}
}

func TestSPAKE2_FullExchange(t *testing.T) {
	password := "test-connection-code-1234"

	alice, err := NewState(password)
	if err != nil {
		t.Fatalf("alice state: %v", err)
	}
	bob, err := NewState(password)
	if err != nil {
		t.Fatalf("bob state: %v", err)
	}

	aliceShared, bobShared, err := exchangeTest(alice, bob)
	if err != nil {
		t.Fatalf("compute shared: %v", err)
	}

	aliceM := alice.BlindedBytesM()
	bobM := bob.BlindedBytesM()
	aliceN := alice.BlindedBytesN()
	bobN := bob.BlindedBytesN()

	aliceIsServer := string(aliceM) > string(bobM)

	var alicePoint, bobPoint []byte
	if aliceIsServer {
		alicePoint = aliceN
		bobPoint = bobM
	} else {
		alicePoint = aliceM
		bobPoint = bobN
	}

	aliceCKey, aliceEKey, err := DeriveSessionKey(aliceShared, alicePoint, bobPoint, testFingerprint, testFingerprintB)
	if err != nil {
		t.Fatalf("alice key: %v", err)
	}
	bobCKey, bobEKey, err := DeriveSessionKey(bobShared, bobPoint, alicePoint, testFingerprintB, testFingerprint)
	if err != nil {
		t.Fatalf("bob key: %v", err)
	}

	aliceNonce := []byte("alice-nonce-1234")
	bobNonce := []byte("bob-nonce-567890")

	aliceConfirm, _ := ComputeConfirm(aliceCKey, alicePoint, bobPoint, aliceNonce, testFingerprint, testFingerprintB)
	bobConfirm, _ := ComputeConfirm(bobCKey, bobPoint, alicePoint, bobNonce, testFingerprintB, testFingerprint)

	if !VerifyConfirm(aliceCKey, alicePoint, bobPoint, bobNonce, testFingerprint, testFingerprintB, bobConfirm) {
		t.Fatal("alice rejected bob's confirm")
	}
	if !VerifyConfirm(bobCKey, bobPoint, alicePoint, aliceNonce, testFingerprintB, testFingerprint, aliceConfirm) {
		t.Fatal("bob rejected alice's confirm")
	}

	aliceMetadata := []byte("10.0.0.1:12345")
	bobMetadata := []byte("10.0.0.2:54321")

	aad := SessionAAD(alicePoint, bobPoint)

	aliceEnc, err := EncryptMetadata(aliceEKey, aad, aliceMetadata)
	if err != nil {
		t.Fatalf("alice encrypt: %v", err)
	}
	bobEnc, err := EncryptMetadata(bobEKey, aad, bobMetadata)
	if err != nil {
		t.Fatalf("bob encrypt: %v", err)
	}

	aliceDec, err := DecryptMetadata(aliceEKey, aad, bobEnc)
	if err != nil {
		t.Fatalf("alice decrypt: %v", err)
	}
	bobDec, err := DecryptMetadata(bobEKey, aad, aliceEnc)
	if err != nil {
		t.Fatalf("bob decrypt: %v", err)
	}

	if string(aliceDec) != string(bobMetadata) {
		t.Fatalf("alice got %q, want %q", aliceDec, bobMetadata)
	}
	if string(bobDec) != string(aliceMetadata) {
		t.Fatalf("bob got %q, want %q", bobDec, aliceMetadata)
	}
}

func TestSPAKE2_ReplayConfirm(t *testing.T) {
	password := "replay-test"
	alice1, _ := NewState(password)
	bob1, _ := NewState(password)

	alice1Shared, _, err := exchangeTest(alice1, bob1)
	if err != nil {
		t.Fatalf("session 1 exchange: %v", err)
	}

	alice1M := alice1.BlindedBytesM()
	bob1M := bob1.BlindedBytesM()
	alice1N := alice1.BlindedBytesN()
	bob1N := bob1.BlindedBytesN()

	alice1IsServer := string(alice1M) > string(bob1M)
	var alice1Point, bob1Point []byte
	if alice1IsServer {
		alice1Point = alice1N
		bob1Point = bob1M
	} else {
		alice1Point = alice1M
		bob1Point = bob1N
	}

	ck1, _, _ := DeriveSessionKey(alice1Shared, alice1Point, bob1Point, testFingerprint, testFingerprintB)

	nonce := []byte("session1-nonce-123")
	confirm, _ := ComputeConfirm(ck1, alice1Point, bob1Point, nonce, testFingerprint, testFingerprintB)

	alice2, _ := NewState(password)
	bob2, _ := NewState(password)

	alice2Shared, _, _ := exchangeTest(alice2, bob2)

	alice2M := alice2.BlindedBytesM()
	bob2M := bob2.BlindedBytesM()
	alice2N := alice2.BlindedBytesN()
	bob2N := bob2.BlindedBytesN()

	alice2IsServer := string(alice2M) > string(bob2M)
	var alice2Point, bob2Point []byte
	if alice2IsServer {
		alice2Point = alice2N
		bob2Point = bob2M
	} else {
		alice2Point = alice2M
		bob2Point = bob2N
	}

	ck2, _, _ := DeriveSessionKey(alice2Shared, alice2Point, bob2Point, testFingerprint, testFingerprintB)

	if VerifyConfirm(ck2, alice2Point, bob2Point, nonce, testFingerprintB, testFingerprint, confirm) {
		t.Fatal("replayed confirm should not verify with different session")
	}
}

func TestSPAKE2_ComputeShared_InvalidPoint(t *testing.T) {
	s, err := NewState("test")
	if err != nil {
		t.Fatalf("state: %v", err)
	}

	if _, err := s.ComputeShared([]byte("short"), true); err == nil {
		t.Fatal("expected error for short point")
	}

	invalidPoint := make([]byte, 97)
	invalidPoint[0] = 0x04
	if _, err := s.ComputeShared(invalidPoint, true); err == nil {
		t.Fatal("expected error for invalid point (all zeros)")
	}
}

func TestSPAKE2_BlindedBytes_Length(t *testing.T) {
	s, err := NewState("test")
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	bm := s.BlindedBytesM()
	if len(bm) != 97 {
		t.Fatalf("blinded M bytes length %d, want 97", len(bm))
	}
	if bm[0] != 0x04 {
		t.Fatalf("expected uncompressed point marker 0x04, got 0x%02x", bm[0])
	}
	bn := s.BlindedBytesN()
	if len(bn) != 97 {
		t.Fatalf("blinded N bytes length %d, want 97", len(bn))
	}
	if bn[0] != 0x04 {
		t.Fatalf("expected uncompressed point marker 0x04, got 0x%02x", bn[0])
	}
}

func TestSPAKE2_DeterministicBlindedBytes(t *testing.T) {
	password := strings.Repeat("a", 100)
	s, err := NewState(password)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	b1 := s.BlindedBytesM()
	b2 := s.BlindedBytesM()
	if string(b1) != string(b2) {
		t.Fatal("BlindedBytesM not deterministic on same state")
	}
	b3 := s.BlindedBytesN()
	b4 := s.BlindedBytesN()
	if string(b3) != string(b4) {
		t.Fatal("BlindedBytesN not deterministic on same state")
	}
}

func TestSPAKE2_WeierstrassY_RoundTrip(t *testing.T) {
	curve := Curve
	x, y := HashToCurve(curve, []byte("test-seed"))
	if y == nil {
		t.Fatal("HashToCurve returned nil y")
	}

	y2 := ComputeWeierstrassY(curve, x)
	if y2 == nil {
		t.Fatal("ComputeWeierstrassY returned nil")
	}
	if y.Cmp(y2) != 0 {
		t.Fatal("ComputeWeierstrassY did not match HashToCurve y")
	}
}

func TestSPAKE2_SessionAAD_Commutativity(t *testing.T) {
	a := []byte{0x04, 0x01, 0x02, 0x03}
	b := []byte{0x04, 0x03, 0x02, 0x01}
	ab := SessionAAD(a, b)
	ba := SessionAAD(b, a)
	if string(ab) != string(ba) {
		t.Fatal("SessionAAD(a, b) != SessionAAD(b, a)")
	}
}

func TestSPAKE2_SessionAAD_IdenticalPoints(t *testing.T) {
	a := []byte{0x04, 0x01, 0x02, 0x03}
	result := SessionAAD(a, a)
	if string(result) != string(append(a, a...)) {
		t.Fatal("SessionAAD(a, a) should produce a||a")
	}
}

func TestSPAKE2_ComputeShared_OffCurve(t *testing.T) {
	s, err := NewState("test")
	if err != nil {
		t.Fatalf("state: %v", err)
	}

	offCurve := make([]byte, 97)
	offCurve[0] = 0x04
	offCurve[1] = 0x01
	offCurve[49] = 0x01
	if _, err := s.ComputeShared(offCurve, true); err == nil {
		t.Fatal("expected error for point not on curve")
	}
}

func TestSPAKE2_RoleAssignment(t *testing.T) {
	passwords := []string{"a", "b", "abc", "xyz", "short", "a-longer-password-1234"}
	for i, pw1 := range passwords {
		for j, pw2 := range passwords {
			if i == j {
				continue
			}
			s1, _ := NewState(pw1)
			s2, _ := NewState(pw2)
			p1 := s1.BlindedBytesM()
			p2 := s2.BlindedBytesM()

			s1isServer := string(p1) > string(p2)
			s2isServer := string(p2) > string(p1)

			if s1isServer == s2isServer {
				t.Fatalf("role assignment not opposite for (%q, %q): s1=%v s2=%v", pw1, pw2, s1isServer, s2isServer)
			}
		}
	}
}

func TestSPAKE2_PasswordToScalar_LongPassword(t *testing.T) {
	long := strings.Repeat("x", 256)
	s := PasswordToScalar(long)
	if s.Sign() == 0 {
		t.Fatal("long password produced zero scalar")
	}
	if s.Cmp(Curve.Params().N) >= 0 {
		t.Fatal("scalar >= curve order N")
	}
}

func TestSPAKE2_PasswordToScalar_Empty(t *testing.T) {
	s := PasswordToScalar("")
	if s.Sign() == 0 {
		t.Fatal("empty password should produce non-zero scalar")
	}
}

func TestSPAKE2_ZeroBytes(t *testing.T) {
	b := []byte{0x01, 0x02, 0x03, 0x04}
	ZeroBytes(b)
	for i, v := range b {
		if v != 0 {
			t.Errorf("ZeroBytes: byte %d is %d, want 0", i, v)
		}
	}
}

func TestSPAKE2_ZeroBytes_Empty(t *testing.T) {
	ZeroBytes(nil)
	ZeroBytes([]byte{})
}

func TestSPAKE2_Destroy_ZerosFields(t *testing.T) {
	s, err := NewState("test-password")
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	s.Destroy()
	if s.pwScalar.Sign() != 0 {
		t.Error("pwScalar not zeroed")
	}
	if s.scalarM.Sign() != 0 {
		t.Error("scalarM not zeroed")
	}
	if s.scalarN.Sign() != 0 {
		t.Error("scalarN not zeroed")
	}
	if s.blindedXM.Sign() != 0 {
		t.Error("blindedXM not zeroed")
	}
	if s.blindedYM.Sign() != 0 {
		t.Error("blindedYM not zeroed")
	}
	if s.blindedXN.Sign() != 0 {
		t.Error("blindedXN not zeroed")
	}
	if s.blindedYN.Sign() != 0 {
		t.Error("blindedYN not zeroed")
	}
}

func TestSPAKE2_HashToCurve_RetryOnZeroX(t *testing.T) {
	curve := Curve
	// Pick a seed whose SHA-256 mod p == 0; this is extremely unlikely
	// but we verify the loop doesn't hang by testing that a candidate
	// with x==0 (mod p) would cause a retry.
	// Instead, verify that HashToCurve never returns x==0 for many seeds.
	for i := 0; i < 100; i++ {
		seed := make([]byte, 32)
		rand.Read(seed)
		x, y := HashToCurve(curve, seed)
		if x.Sign() == 0 {
			t.Errorf("HashToCurve returned x=0 for seed %x; loop may have terminated early", seed)
		}
		if !curve.IsOnCurve(x, y) {
			t.Errorf("HashToCurve returned point not on curve for seed %x", seed)
		}
	}
}

func TestSPAKE2_ComputeWeierstrassY_NilReturn(t *testing.T) {
	curve := Curve
	// ComputeWeierstrassY returns nil when the sqrt fails (y2 != rhs).
	// For a given x, y^2 = x^3 - 3x + B mod p.
	// About half of the x values have no quadratic residue (no y).
	// We can find such an x by brute force.
	for xVal := int64(2); xVal < 10000; xVal++ {
		x := big.NewInt(xVal)
		y := ComputeWeierstrassY(curve, x)
		if y == nil {
			return
		}
	}
	t.Fatal("could not find x that produces nil y; test may be flaky")
}

func TestSPAKE2_ComputeWeierstrassY_RhsZero(t *testing.T) {
	curve := Curve
	// ComputeWeierstrassY returns nil when rhs is not a quadratic residue.
	// For x=0 and x=1, the rhs may not be a square; expected to return nil.
	if y := ComputeWeierstrassY(curve, big.NewInt(0)); y != nil {
		t.Logf("x=0 gave y=%s (unexpectedly on curve)", y)
	}
	if y := ComputeWeierstrassY(curve, big.NewInt(1)); y != nil {
		t.Logf("x=1 gave y=%s (unexpectedly on curve)", y)
	}
	// Use a known valid seed point to verify ComputeWeierstrassY produces correct y.
	x, y := HashToCurve(curve, []byte("qvole-spake2-M-v2"))
	y2 := ComputeWeierstrassY(curve, x)
	if y2 == nil || y2.Cmp(y) != 0 {
		t.Fatal("ComputeWeierstrassY did not match HashToCurve y for M")
	}
}

func TestSPAKE2_ComputeShared_ExactLengthPad(t *testing.T) {
	s, err := NewState("test")
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	peer, err := NewState("test")
	if err != nil {
		t.Fatalf("peer state: %v", err)
	}

	aliceShared, _, err := exchangeTest(s, peer)
	if err != nil {
		t.Fatalf("compute shared: %v", err)
	}
	if len(aliceShared) != 48 {
		t.Fatalf("shared length %d, want 48", len(aliceShared))
	}
}

func TestSPAKE2_Confirm_EmptyNonceReturnsError(t *testing.T) {
	sessionKey := make([]byte, 32)
	rand.Read(sessionKey)
	_, err := ComputeConfirm(sessionKey, []byte("a"), []byte("b"), []byte{}, testFingerprint, testFingerprintB)
	if err == nil {
		t.Fatal("expected error for empty nonce")
	}
}

func TestSPAKE2_EncryptMetadata_EmptyPlaintext(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aad := []byte("test-aad")

	ciphertext, err := EncryptMetadata(key, aad, []byte{})
	if err != nil {
		t.Fatalf("encrypt empty: %v", err)
	}

	plaintext, err := DecryptMetadata(key, aad, ciphertext)
	if err != nil {
		t.Fatalf("decrypt empty: %v", err)
	}

	if len(plaintext) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes: %x", len(plaintext), plaintext)
	}
}

func TestSPAKE2_DecryptMetadata_TruncatedGCMTag(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aad := []byte("test-aad")

	ciphertext, err := EncryptMetadata(key, aad, []byte("hello"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	// Truncate the GCM auth tag (last 16 bytes are the tag)
	if len(ciphertext) > 16 {
		truncated := ciphertext[:len(ciphertext)-8]
		_, err = DecryptMetadata(key, aad, truncated)
		if err == nil {
			t.Fatal("expected error for truncated GCM tag")
		}
	}
}

func TestSPAKE2_NewState_EmptyPassword(t *testing.T) {
	s, err := NewState("")
	if err != nil {
		t.Fatalf("NewState empty password: %v", err)
	}
	bm := s.BlindedBytesM()
	if len(bm) != 97 {
		t.Fatalf("blinded M bytes length %d, want 97", len(bm))
	}
	if bm[0] != 0x04 {
		t.Fatalf("expected uncompressed point marker 0x04, got 0x%02x", bm[0])
	}
	if !Curve.IsOnCurve(s.blindedXM, s.blindedYM) {
		t.Fatal("blinded M point not on curve for empty password")
	}
	bn := s.BlindedBytesN()
	if len(bn) != 97 {
		t.Fatalf("blinded N bytes length %d, want 97", len(bn))
	}
	if bn[0] != 0x04 {
		t.Fatalf("expected uncompressed point marker 0x04, got 0x%02x", bn[0])
	}
	if !Curve.IsOnCurve(s.blindedXN, s.blindedYN) {
		t.Fatal("blinded N point not on curve for empty password")
	}
}

func TestSPAKE2_DeriveSessionKey_OrderingIndependence(t *testing.T) {
	shared := make([]byte, 32)
	rand.Read(shared)
	pointA := []byte("point-a-32-bytes-long-padding!!!")
	pointB := []byte("point-b-32-bytes-long-padding!!!")

	ck1, ek1, err := DeriveSessionKey(shared, pointA, pointB, testFingerprint, testFingerprintB)
	if err != nil {
		t.Fatalf("derive key 1: %v", err)
	}

	ck2, ek2, err := DeriveSessionKey(shared, pointB, pointA, testFingerprint, testFingerprintB)
	if err != nil {
		t.Fatalf("derive key 2: %v", err)
	}

	if string(ck1) != string(ck2) {
		t.Fatal("confirmKey differs when point order is swapped")
	}
	if string(ek1) != string(ek2) {
		t.Fatal("encKey differs when point order is swapped")
	}
}

func TestSPAKE2_Confirm_BitDiffInNonce(t *testing.T) {
	sessionKey := make([]byte, 32)
	rand.Read(sessionKey)
	nonce1 := []byte("0123456789abcdef")
	nonce2 := []byte("0123456789abcdee") // differ in last bit

	c1, _ := ComputeConfirm(sessionKey, []byte("a"), []byte("b"), nonce1, testFingerprint, testFingerprintB)
	c2, _ := ComputeConfirm(sessionKey, []byte("a"), []byte("b"), nonce2, testFingerprint, testFingerprintB)

	if string(c1) == string(c2) {
		t.Fatal("different nonces should produce different confirms")
	}
}

// TestSPAKE2_IndependentScalars asserts that NewState does not reuse a single
// ephemeral scalar for both blinded points. If a single scalar r were reused,
// an observer could subtract the two captured blinded points to cancel the
// r*G term and recover pw*(M-N), enabling offline dictionary attacks.
func TestSPAKE2_IndependentScalars(t *testing.T) {
	for i := 0; i < 100; i++ {
		s, err := NewState("test-password")
		if err != nil {
			t.Fatalf("state %d: %v", i, err)
		}
		if s.scalarM.Cmp(s.scalarN) == 0 {
			t.Fatalf("iteration %d: scalarM == scalarN (scalars not independent)", i)
		}
	}
}

// TestSPAKE2_NoOfflineOracle is the key regression test for the critical fix.
// If the implementation correctly uses independent ephemeral scalars, then
// blindedM - blindedN is NOT a deterministic function of the password, and
// computing pw_candidate*(M-N) for wrong candidates should not match the
// captured delta. We construct the test to fail loudly if a future refactor
// regresses to a single shared scalar.
//
// Note: this test is necessarily probabilistic. The probability that a wrong
// candidate happens to match by accident is ~1/2^256; running 50 candidates
// gives a false-pass probability indistinguishable from zero.
func TestSPAKE2_NoOfflineOracle(t *testing.T) {
	const correctPassword = "correct-horse-battery-staple"
	wrongCandidates := []string{
		"wrong-password-1",
		"wrong-password-2",
		"password",
		"12345678",
		"",
		"correct-horse-battery-stapl",   // 1-char short
		"Correct-Horse-Battery-Staple",  // case swap
		"correct-horse-battery-staple!", // extra char
	}

	state, err := NewState(correctPassword)
	if err != nil {
		t.Fatalf("state: %v", err)
	}

	bmX, bmY := elliptic.Unmarshal(Curve, state.BlindedBytesM())
	bnX, bnY := elliptic.Unmarshal(Curve, state.BlindedBytesN())
	if bmX == nil || bnX == nil {
		t.Fatalf("could not unmarshal blinded points")
	}

	// captured delta = blindedM - blindedN
	negBnY := new(big.Int).Sub(Curve.Params().P, bnY)
	deltaX, deltaY := Curve.Add(bmX, bmY, bnX, negBnY)

	// Public constant T = M - N (computed once, like an attacker would)
	negNY := new(big.Int).Sub(Curve.Params().P, Ny)
	tX, tY := Curve.Add(Mx, My, Nx, negNY)

	for _, candidate := range wrongCandidates {
		pwScalar := PasswordToScalar(candidate)
		candX, candY := Curve.ScalarMult(tX, tY, scalarBytes(pwScalar))
		if candX.Cmp(deltaX) == 0 && candY.Cmp(deltaY) == 0 {
			t.Fatalf("offline oracle matched for wrong candidate %q: "+
				"scalar reuse regression?", candidate)
		}
	}

	// With independent scalars, blindedM - blindedN = (rM - rN)*G + pw*(M-N),
	// so even the correct password does NOT match delta (unless rM == rN,
	// which has probability ~1/2^256). A match would indicate a regression
	// to the old single-scalar behavior.
	correctScalar := PasswordToScalar(correctPassword)
	correctX, correctY := Curve.ScalarMult(tX, tY, scalarBytes(correctScalar))
	if correctX.Cmp(deltaX) == 0 && correctY.Cmp(deltaY) == 0 {
		t.Fatal("correct password matched delta; single-scalar regression?")
	}
}

func TestSPAKE2_Confirm_BindsBothFingerprints(t *testing.T) {
	sessionKey := make([]byte, 32)
	rand.Read(sessionKey)
	myPoint := []byte("point-a")
	peerPoint := []byte("point-b")
	nonce := []byte("0123456789abcdef")

	// Alice -> Bob: sender is Alice's fingerprint, receiver is Bob's.
	confirm := mustConfirm(t, sessionKey, myPoint, peerPoint, nonce, testFingerprint, testFingerprintB)
	if !VerifyConfirm(sessionKey, myPoint, peerPoint, nonce, testFingerprintB, testFingerprint, confirm) {
		t.Fatal("Bob rejected Alice's correctly bound confirm")
	}

	// A relay substitutes Alice's view of Bob's fingerprint. The resulting
	// confirm must not verify at Bob, because Bob checks his own fingerprint.
	substituted := mustConfirm(t, sessionKey, myPoint, peerPoint, nonce, testFingerprint, bytes.Repeat([]byte{0x42}, 32))
	if VerifyConfirm(sessionKey, myPoint, peerPoint, nonce, testFingerprintB, testFingerprint, substituted) {
		t.Fatal("confirm with a substituted receiver fingerprint verified")
	}

	// Likewise, checking a genuine confirm against a substituted peer
	// fingerprint must fail.
	if VerifyConfirm(sessionKey, myPoint, peerPoint, nonce, testFingerprintB, bytes.Repeat([]byte{0x43}, 32), confirm) {
		t.Fatal("genuine confirm verified against a substituted peer fingerprint")
	}
}

func TestSPAKE2_Confirm_RejectsReflection(t *testing.T) {
	sessionKey := make([]byte, 32)
	rand.Read(sessionKey)
	nonce := []byte("0123456789abcdef")

	if _, err := ComputeConfirm(sessionKey, []byte("a"), []byte("b"), nonce, testFingerprint, testFingerprint); err == nil {
		t.Fatal("ComputeConfirm accepted identical sender/receiver fingerprints")
	}
	if VerifyConfirm(sessionKey, []byte("a"), []byte("b"), nonce, testFingerprint, testFingerprint, make([]byte, 32)) {
		t.Fatal("VerifyConfirm accepted a reflected fingerprint")
	}
}

func TestSPAKE2_DeriveSessionKey_BindsFingerprints(t *testing.T) {
	shared := make([]byte, 32)
	rand.Read(shared)
	pointA := []byte("point-a")
	pointB := []byte("point-b")

	ck1, _, err := DeriveSessionKey(shared, pointA, pointB, testFingerprint, testFingerprintB)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	// Fingerprint order is sorted, so the other side derives the same key.
	ck2, _, err := DeriveSessionKey(shared, pointA, pointB, testFingerprintB, testFingerprint)
	if err != nil {
		t.Fatalf("derive (swapped): %v", err)
	}
	if !bytes.Equal(ck1, ck2) {
		t.Fatal("fingerprint order should not affect the session key")
	}
	// A substituted peer fingerprint must produce a different key.
	ck3, _, err := DeriveSessionKey(shared, pointA, pointB, testFingerprint, bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatalf("derive (substituted): %v", err)
	}
	if bytes.Equal(ck1, ck3) {
		t.Fatal("session key did not bind the peer fingerprint")
	}
}

func mustConfirm(t *testing.T, key, myPoint, peerPoint, nonce, senderFP, receiverFP []byte) []byte {
	t.Helper()
	confirm, err := ComputeConfirm(key, myPoint, peerPoint, nonce, senderFP, receiverFP)
	if err != nil {
		t.Fatalf("ComputeConfirm: %v", err)
	}
	return confirm
}

// TestSPAKE2_GoldenVectors pins protocol 0.3 (P-384) outputs. Any change to
// hash-to-curve, the password KDF, scalar reduction, point encoding or the
// shared-secret encoding breaks wire compatibility and must fail here.
// Independent implementations pin the same values.
func TestSPAKE2_GoldenVectors(t *testing.T) {
	hexOf := func(b []byte) string { return hex.EncodeToString(b) }
	seq := func(start byte) *big.Int {
		b := make([]byte, wideLen)
		for i := range b {
			b[i] = start + byte(i)
		}
		s := new(big.Int).SetBytes(b)
		return s.Mod(s, Curve.Params().N)
	}
	want := map[string]string{
		"Mx":     "a570d2b54840700e2cad33874f03d18dd2a7427030ac04528bb11edd1b6cda874d6f96a384417c7fecf97f676e1fe335",
		"My":     "62cb2ad6abdc57f8dea37d4871e3bc42c4d7b80d00375577902189d253a7c88d27f910a2d1689fa05b7459a41ed9ea57",
		"Nx":     "92b978277e9d6e9aee25f875c924ae3c0182e907a1c6c85de5ee68ed533adbf8ce46b4e6368436332f8f287f642c8df8",
		"Ny":     "ea7c19cbba01627225abea932cbe5ee8e57ddefbd18d00bae34d3bbf48d398c390436d2228eb6a5891b446eb651a27ef",
		"pw":     "c3f600ad4346bb465a36b01a6e0defecf31aad2317038e95a062ff79875e9181e932145829169d444f6e414b65733f39",
		"aM":     "04d15862ef24692b51a80b9c5acb5ecec00fa07537d0018b206e5781731583143a75477fae07addef374dc43cb9e77af53f95fb1de973181be9441e6ff821946af2f0ba42b229e8553d43e781fb0808313dfe80cf1587e60c6a35ae87181a4f253",
		"aN":     "0424a7ad8ab18df4366d744a5ff2b6c90a6f43b8010e62457f97ad1a4b71d58f42cd20104e5ebc4ba27adc852147854d00147b5cdda17f85e930c25eb77b5945b2d9fe353080c260798b98fba615797e6bef4f2c6ad369035ea34ee641644e5999",
		"bM":     "043b2945506410ecef2de3bfac9f62060fcdfc539beb2a76b166fefd911c558ba0412a34c0b49137423eaddf432a108f7202040031f5c0212fb79553f58f0e2e1bf45a407f7e74470d661fdd3e7499e75932a9506ca162c0e08947ad643c4c6f38",
		"bN":     "0456fbf67448e97dd7f1d4887f6f37bdbc74d5921b615a75866068a02dbf7043959b9ca11f2301f9b31b23d8ce78c51e4958248d3416c667dace5f2228a301de22756bef383b7c93f6844402a29d4a60ae2eeb7af6ee5138782290d58a273c7ece",
		"shared": "576582112a530ff9aae390da990039b0450d330b03dc3d20de7261c485b48e1f9f7f14625933c16931ac8a8ad2f96635",
	}
	if kdfIterations != 600000 {
		t.Skip("golden vectors assume the default 600000 KDF iterations")
	}
	pw := PasswordToScalar("7311-golden-vector-test")
	a := newStateFromScalars(Curve, pw, seq(0x01), seq(0x41))
	b := newStateFromScalars(Curve, pw, seq(0x81), seq(0xc1))
	sa, err := a.ComputeShared(b.BlindedBytesM(), true)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := b.ComputeShared(a.BlindedBytesN(), false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{
		"Mx": hexOf(scalarBytes(Mx)), "My": hexOf(scalarBytes(My)),
		"Nx": hexOf(scalarBytes(Nx)), "Ny": hexOf(scalarBytes(Ny)),
		"pw": hexOf(scalarBytes(pw)),
		"aM": hexOf(a.BlindedBytesM()), "aN": hexOf(a.BlindedBytesN()),
		"bM": hexOf(b.BlindedBytesM()), "bN": hexOf(b.BlindedBytesN()),
		"shared": hexOf(sa),
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}
	if hexOf(sb) != hexOf(sa) {
		t.Error("shared secrets differ between roles")
	}
}

// TestPasswordKey_MatchesDirectDerivation checks that the shared derivation
// yields the same scalar as PasswordToScalar and survives State.Destroy.
func TestPasswordKey_MatchesDirectDerivation(t *testing.T) {
	const pw = "password-key-test"
	key := NewPasswordKey(pw)
	want := PasswordToScalar(pw)
	if key.scalar.Cmp(want) != 0 {
		t.Fatal("PasswordKey scalar differs from PasswordToScalar")
	}
	s, err := key.NewState()
	if err != nil {
		t.Fatal(err)
	}
	s.Destroy()
	if key.scalar.Cmp(want) != 0 {
		t.Fatal("State.Destroy changed the shared key")
	}
	if key.RoomID() != NewPasswordKey(pw).RoomID() {
		t.Fatal("RoomID is not deterministic")
	}
	key.Destroy()
	if key.scalar.Sign() != 0 {
		t.Fatal("Destroy did not zero the scalar")
	}
}

// TestRoomID_GoldenVectors pins protocol 0.4 room identifiers. Independent
// implementations pin the same values.
func TestRoomID_GoldenVectors(t *testing.T) {
	if kdfIterations != 600000 {
		t.Skip("golden vectors assume the default 600000 KDF iterations")
	}
	for pw, want := range map[string]string{
		"":                                 "fd2b8d8a",
		"hello":                            "8aed2ca6",
		"my-secret-code":                   "763b9328",
		"0123456789abcdef0123456789abcdef": "e09b7901",
	} {
		if got := NewPasswordKey(pw).RoomID(); got != want {
			t.Errorf("RoomID(%q) = %q, want %q", pw, got, want)
		}
	}
}
