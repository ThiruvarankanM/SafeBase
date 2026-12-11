package proxy

import (
	"encoding/binary"
	"testing"
)

func TestAuthNeedsReply(t *testing.T) {
	for authType, want := range map[uint32]bool{0: false, 3: true, 5: true, 10: true, 11: true, 12: false} {
		if got := authNeedsReply(authType); got != want {
			t.Errorf("authNeedsReply(%d) = %v, want %v", authType, got, want)
		}
	}
}

func TestIsEncryptionRequest(t *testing.T) {
	req := func(code uint32) []byte {
		b := make([]byte, 8)
		binary.BigEndian.PutUint32(b[0:4], 8)
		binary.BigEndian.PutUint32(b[4:8], code)
		return b
	}
	if !isEncryptionRequest(req(pgSSLRequest)) || !isEncryptionRequest(req(pgGSSENCRequest)) {
		t.Fatal("SSL and GSSENC requests must be detected")
	}
	if isEncryptionRequest(req(196608)) {
		t.Fatal("protocol 3.0 startup is not an encryption request")
	}
}

func TestPGErrorMessage(t *testing.T) {
	body := []byte("SFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00")
	if got := pgErrorMessage(body); got != "password authentication failed" {
		t.Fatalf("got %q", got)
	}
}
