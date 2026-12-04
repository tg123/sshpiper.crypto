// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package ssh

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// These public test keys and composite signature vectors come from OpenSSH
// V_10_6_P1, regress/unittests/{sshkey,crypto}/testdata.
func mldsa44Ed25519Fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/mldsa_ed25519/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mldsa44Ed25519TestKey(t *testing.T) *mldsa44Ed25519PrivateKey {
	t.Helper()
	key, err := ParseRawPrivateKey(mldsa44Ed25519Fixture(t, "mldsa44_ed25519_1"))
	if err != nil {
		t.Fatal(err)
	}
	return key.(*mldsa44Ed25519PrivateKey)
}

func TestMLDSA44Ed25519OpenSSH(t *testing.T) {
	key := mldsa44Ed25519TestKey(t)
	pub, err := NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	authorized := mldsa44Ed25519Fixture(t, "mldsa44_ed25519_1.pub")
	parsed, _, _, _, err := ParseAuthorizedKey(authorized)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Marshal(), pub.Marshal()) {
		t.Fatal("OpenSSH private key expanded to a different public key")
	}
	if got, want := FingerprintSHA256(pub), strings.TrimSpace(string(mldsa44Ed25519Fixture(t, "mldsa44_ed25519_1.fp"))); got != want {
		t.Fatalf("fingerprint = %q, want %q", got, want)
	}
	if !bytes.Equal(MarshalAuthorizedKey(parsed), MarshalAuthorizedKey(pub)) {
		t.Fatal("authorized key round trip changed the key")
	}
	encrypted := mldsa44Ed25519Fixture(t, "mldsa44_ed25519_1_pw")
	passphrase := bytes.TrimSpace(mldsa44Ed25519Fixture(t, "pw"))
	signer, err := ParsePrivateKeyWithPassphrase(encrypted, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pub.Marshal()) {
		t.Fatal("encrypted OpenSSH key expanded to a different public key")
	}
	var missing *PassphraseMissingError
	if _, err := ParsePrivateKey(encrypted); !errors.As(err, &missing) {
		t.Fatalf("ParsePrivateKey(encrypted) = %v, want PassphraseMissingError", err)
	}
	if !bytes.Equal(missing.PublicKey.Marshal(), pub.Marshal()) {
		t.Fatal("passphrase error contained the wrong public key")
	}
	if _, err := ParsePrivateKeyWithPassphrase(encrypted, []byte("wrong")); err == nil {
		t.Fatal("accepted the wrong passphrase")
	}

	certKey, _, _, _, err := ParseAuthorizedKey(mldsa44Ed25519Fixture(t, "mldsa44_ed25519_1-cert.pub"))
	if err != nil {
		t.Fatal(err)
	}
	cert := certKey.(*Certificate)
	if cert.Type() != CertAlgoMLDSA44ED25519 || !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
		t.Fatal("OpenSSH certificate has the wrong subject key")
	}
	if err := cert.SignatureKey.Verify(cert.bytesForSigning(), cert.Signature); err != nil {
		t.Fatalf("OpenSSH certificate signature: %v", err)
	}
	if _, err := ParsePublicKey(cert.Marshal()); err != nil {
		t.Fatalf("certificate round trip: %v", err)
	}
}

func TestMLDSA44Ed25519KnownAnswer(t *testing.T) {
	var vector struct {
		Message []byte `json:"m"`
		Public  []byte `json:"pk"`
		Private []byte `json:"sk"`
		Sig     []byte `json:"s"`
		Context []byte `json:"sWithContext"`
	}
	if err := json.Unmarshal(mldsa44Ed25519Fixture(t, "composite.json"), &vector); err != nil {
		t.Fatal(err)
	}
	raw := Marshal(openSSHMLDSA44Ed25519PrivateKey{Pub: vector.Public, Seeds: vector.Private})
	key, err := parseMLDSA44Ed25519PrivateKey(raw)
	if err != nil {
		t.Fatalf("OpenSSH key expansion vector: %v", err)
	}
	signer, err := NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.PublicKey()
	sig := &Signature{Format: KeyAlgoMLDSA44ED25519, Blob: vector.Sig}
	if err := pub.Verify(vector.Message, sig); err != nil {
		t.Fatalf("OpenSSH signature vector: %v", err)
	}
	if err := pub.Verify(vector.Message, &Signature{Format: sig.Format, Blob: vector.Context}); err == nil {
		t.Fatal("accepted a composite signature using a nonempty context")
	}
	generated, err := signer.Sign(rand.Reader, vector.Message)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(vector.Message, generated); err != nil {
		t.Fatal(err)
	}
	// Ed25519 is deterministic, so this also checks signing against the
	// independent vector despite ML-DSA's randomized signing.
	if !bytes.Equal(generated.Blob[len(generated.Blob)-64:], vector.Sig[len(vector.Sig)-64:]) {
		t.Fatal("Ed25519 signature differs from the OpenSSH vector")
	}
}

func TestMLDSA44Ed25519RejectInvalid(t *testing.T) {
	key := mldsa44Ed25519TestKey(t)
	signer, err := NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.PublicKey()
	data := []byte("composite signatures require both components")
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		data []byte
		sig  *Signature
	}{
		{"wrong message", []byte("different message"), sig},
		{"wrong format", data, &Signature{Format: KeyAlgoED25519, Blob: sig.Blob}},
		{"empty", data, &Signature{Format: sig.Format}},
		{"truncated", data, &Signature{Format: sig.Format, Blob: sig.Blob[:len(sig.Blob)-1]}},
		{"extended", data, &Signature{Format: sig.Format, Blob: append(bytes.Clone(sig.Blob), 0)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := pub.Verify(tt.data, tt.sig); err == nil {
				t.Fatal("accepted invalid signature")
			}
		})
	}
	for _, offset := range []int{0, len(sig.Blob) - 1} {
		bad := bytes.Clone(sig.Blob)
		bad[offset] ^= 1
		if err := pub.Verify(data, &Signature{Format: sig.Format, Blob: bad}); err == nil {
			t.Fatalf("accepted corrupted signature component at offset %d", offset)
		}
	}
	if _, err := key.Sign(rand.Reader, data, crypto.SHA512); err == nil {
		t.Fatal("accepted a prehashed message")
	}
	if _, err := signer.(AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, KeyAlgoED25519); err == nil {
		t.Fatal("accepted a component signature algorithm")
	}

	pubBytes := key.Public().(*mldsa44Ed25519PublicKey).bytes()
	for _, bad := range [][]byte{nil, pubBytes[:len(pubBytes)-1], append(bytes.Clone(pubBytes), 0)} {
		blob := Marshal(struct {
			Name string
			Key  []byte
		}{KeyAlgoMLDSA44ED25519, bad})
		if _, err := ParsePublicKey(blob); err == nil {
			t.Fatal("accepted public key of invalid length")
		}
	}
	if _, err := ParsePublicKey(append(pub.Marshal(), 0)); err == nil {
		t.Fatal("accepted trailing public key data")
	}
	seeds := append(key.mldsa.Bytes(), key.ed25519.Seed()...)
	for _, tt := range []struct {
		name string
		key  openSSHMLDSA44Ed25519PrivateKey
	}{
		{"short seeds", openSSHMLDSA44Ed25519PrivateKey{Pub: pubBytes, Seeds: seeds[:63]}},
		{"long seeds", openSSHMLDSA44Ed25519PrivateKey{Pub: pubBytes, Seeds: append(bytes.Clone(seeds), 0)}},
		{"wrong public key", openSSHMLDSA44Ed25519PrivateKey{Pub: make([]byte, len(pubBytes)), Seeds: seeds}},
		{"bad padding", openSSHMLDSA44Ed25519PrivateKey{Pub: pubBytes, Seeds: seeds, Pad: []byte{2}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseMLDSA44Ed25519PrivateKey(Marshal(tt.key)); err == nil {
				t.Fatal("accepted malformed private key")
			}
		})
	}
}

func TestMLDSA44Ed25519PrivateKeyRoundTrip(t *testing.T) {
	key := mldsa44Ed25519TestKey(t)
	pub, err := NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, encrypted := range []bool{false, true} {
		var block *pem.Block
		passphrase := []byte("test passphrase")
		if encrypted {
			block, err = MarshalPrivateKeyWithPassphrase(key, "composite test key", passphrase)
		} else {
			block, err = MarshalPrivateKey(key, "composite test key")
		}
		if err != nil {
			t.Fatal(err)
		}
		var parsed Signer
		if encrypted {
			parsed, err = ParsePrivateKeyWithPassphrase(pem.EncodeToMemory(block), passphrase)
		} else {
			parsed, err = ParsePrivateKey(pem.EncodeToMemory(block))
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(parsed.PublicKey().Marshal(), pub.Marshal()) {
			t.Fatal("private key round trip changed the public key")
		}
		sig, err := parsed.Sign(rand.Reader, []byte("round trip"))
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.Verify([]byte("round trip"), sig); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMLDSA44Ed25519Piper(t *testing.T) {
	key := mldsa44Ed25519TestKey(t)
	signer, err := NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := &Certificate{
		Key:             signer.PublicKey(),
		CertType:        UserCert,
		ValidPrincipals: []string{"testuser"},
		ValidBefore:     CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	certSigner, err := NewCertSigner(cert, signer)
	if err != nil {
		t.Fatal(err)
	}
	for _, clientSigner := range []Signer{signer, certSigner} {
		t.Run(clientSigner.PublicKey().Type(), func(t *testing.T) {
			hostSigner := signer
			if clientSigner == certSigner {
				hostCert := *cert
				hostCert.CertType = HostCert
				if err := hostCert.SignCert(rand.Reader, signer); err != nil {
					t.Fatal(err)
				}
				hostSigner, err = NewCertSigner(&hostCert, signer)
				if err != nil {
					t.Fatal(err)
				}
			}
			piper := &PiperConfig{
				PublicKeyCallback: func(conn ConnMetadata, pub PublicKey, _ ChallengeContext) (*Upstream, error) {
					if !bytes.Equal(pub.Marshal(), clientSigner.PublicKey().Marshal()) {
						return nil, errors.New("unexpected downstream key")
					}
					upstream := &ServerConfig{
						PublicKeyCallback: func(_ ConnMetadata, pub PublicKey) (*Permissions, error) {
							if !bytes.Equal(pub.Marshal(), signer.PublicKey().Marshal()) {
								return nil, errors.New("unexpected upstream key")
							}
							return nil, nil
						},
					}
					upstream.AddHostKey(signer)
					connUp, err := dialUpstream(simpleEchoHandler, upstream, t)
					if err != nil {
						return nil, err
					}
					return &Upstream{
						Conn: connUp,
						ClientConfig: ClientConfig{
							User:              conn.User(),
							Auth:              []AuthMethod{PublicKeys(signer)},
							HostKeyAlgorithms: []string{KeyAlgoMLDSA44ED25519},
							HostKeyCallback:   FixedHostKey(signer.PublicKey()),
						},
					}, nil
				},
			}
			piper.AddHostKey(hostSigner)
			conn, err := dialPiper(piper, nil, nil, t)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			clientConn, chans, reqs, err := NewClientConn(conn, "", &ClientConfig{
				User:              "testuser",
				Auth:              []AuthMethod{PublicKeys(clientSigner)},
				HostKeyAlgorithms: []string{hostSigner.PublicKey().Type()},
				HostKeyCallback:   FixedHostKey(hostSigner.PublicKey()),
			})
			if err != nil {
				t.Fatal(err)
			}
			client := NewClient(clientConn, chans, reqs)
			defer client.Close()
			channel, requests, err := client.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer channel.Close()
			go DiscardRequests(requests)
			message := []byte("hybrid SSH through sshpiper")
			if _, err := channel.Write(message); err != nil {
				t.Fatal(err)
			}
			if err := channel.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			echo, err := io.ReadAll(channel)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(echo, message) {
				t.Fatalf("echo = %q, want %q", echo, message)
			}
		})
	}
	if !slices.Contains(SupportedAlgorithms().HostKeys, CertAlgoMLDSA44ED25519) {
		t.Fatal("composite certificates not advertised")
	}
}
