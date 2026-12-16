// Copyright 2026 Boshi Lian<farmer1992@gmail.com>. All rights reserved.
// this file is governed by MIT-license
//
// https://github.com/tg123/sshpiper
package ssh

import (
	"errors"
	"io"
	"net"
	"slices"
	"testing"
)

// signedFirst sends a signed request without first querying the server.
type signedFirst struct {
	Signer
	invalid bool
}

func (signedFirst) method() string { return "publickey" }

func (a signedFirst) auth(session []byte, user string, c packetConn, rand io.Reader, _ map[string][]byte) (authResult, []string, error) {
	key := a.PublicKey()
	req := userAuthRequestMsg{User: user, Service: serviceSSH, Method: a.method()}
	sig, err := a.Sign(rand, buildDataSignedForAuth(session, req, key.Type(), key.Marshal()))
	if err != nil {
		return authFailure, nil, err
	}
	if a.invalid {
		sig.Blob[0] ^= 1
	}
	msg := publickeyAuthMsg{
		User: user, Service: serviceSSH, Method: a.method(), HasSig: true,
		Algoname: key.Type(), PubKey: key.Marshal(), Sig: appendString(nil, string(Marshal(sig))),
	}
	if err := c.writePacket(Marshal(&msg)); err != nil {
		return authFailure, nil, err
	}
	return handleAuthResponse(c)
}

// Run the piper on the test goroutine so the callback observations are
// complete even when the client abandons authentication.
func runPiperKeyAuth(t *testing.T, config *PiperConfig, auth ...AuthMethod) *PiperConn {
	t.Helper()
	c, s, err := netPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	config.AddHostKey(testSigners["rsa"])
	done := make(chan error, 1)
	go func() {
		defer c.Close()
		_, _, _, err := NewClientConn(c, "", &ClientConfig{
			User: "alice", Auth: auth, HostKeyCallback: InsecureIgnoreHostKey(),
		})
		done <- err
	}()
	p, err := NewSSHPiperConn(s, config)
	if err != nil {
		s.Close()
	} else {
		defer p.Close()
	}
	if clientErr := <-done; (clientErr == nil) != (err == nil) {
		t.Fatalf("authentication disagreed: client %v, piper %v", clientErr, err)
	} else if err != nil {
		t.Logf("authentication failed: client %v, piper %v", clientErr, err)
	}
	return p
}

func verifiedTestUpstream(t *testing.T) *Upstream {
	t.Helper()
	c, _ := dialTrackedUpstream(t, &ServerConfig{NoClientAuth: true})
	return &Upstream{Conn: c, ClientConfig: ClientConfig{HostKeyCallback: InsecureIgnoreHostKey()}}
}

func TestPiperVerifiedPublicKey(t *testing.T) {
	key := testSigners["ed25519"]
	other := testSigners["ecdsa"]
	for _, tc := range []struct {
		name   string
		auth   AuthMethod
		offers []string
		verify string
	}{
		{"probe only", queryThenFail{key}, []string{key.PublicKey().Type()}, ""},
		{"probe and sign", PublicKeys(key), []string{key.PublicKey().Type()}, key.PublicKey().Type()},
		{"signed first", signedFirst{Signer: key}, []string{key.PublicKey().Type()}, key.PublicKey().Type()},
		{"invalid signature", signedFirst{Signer: key, invalid: true}, []string{key.PublicKey().Type()}, ""},
		{"switch key", queryThenSign{key, other}, []string{key.PublicKey().Type(), other.PublicKey().Type()}, other.PublicKey().Type()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var offers, verified []string
			p := runPiperKeyAuth(t, &PiperConfig{
				CreateChallengeContext: func(ServerPreAuthConn) (ChallengeContext, error) {
					return fakeChallengerContext{}, nil
				},
				PublicKeyCallback: func(conn ConnMetadata, key PublicKey, ctx ChallengeContext) (*Upstream, error) {
					offers = append(offers, key.Type())
					ctx.(fakeChallengerContext)["candidate"] = conn.User() + string(key.Marshal())
					return nil, nil
				},
				VerifiedPublicKeyCallback: func(conn ConnMetadata, key PublicKey, ctx ChallengeContext) (*Upstream, error) {
					if ctx.(fakeChallengerContext)["candidate"] != "alice"+string(key.Marshal()) || conn.User() != "alice" {
						t.Error("verified user/key does not match the offer")
					}
					verified = append(verified, key.Type())
					return verifiedTestUpstream(t), nil
				},
			}, tc.auth)
			if !slices.Equal(offers, tc.offers) {
				t.Fatalf("offers = %v, want %v", offers, tc.offers)
			}
			if tc.verify == "" {
				if p != nil || len(verified) != 0 {
					t.Fatalf("offer without valid proof reached verification: %v", verified)
				}
			} else if p == nil || p.authFailures != 0 || !slices.Equal(verified, []string{tc.verify}) {
				t.Fatalf("want successful authentication with %s, verified %v", tc.verify, verified)
			}
		})
	}
}

func TestPiperVerifiedPublicKeyRetry(t *testing.T) {
	key := testSigners["ed25519"]
	for _, tc := range []struct {
		name             string
		auth             AuthMethod
		verified         int
		authFailures     int
		upstreamFailures int
	}{
		{"offer", PublicKeys(testSigners["ecdsa"], key), 1, 1, 0},
		{"verified", PublicKeys(key), 2, 1, 0},
		{"handshake", PublicKeys(key, key), 2, 0, 0},
		{"upstream", PublicKeys(key), 2, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offers, verified, failures := 0, 0, 0
			p := runPiperKeyAuth(t, &PiperConfig{
				PublicKeyCallback: func(ConnMetadata, PublicKey, ChallengeContext) (*Upstream, error) {
					offers++
					if offers == 1 && tc.name == "offer" {
						return nil, errors.New("offer rejected")
					}
					return nil, nil
				},
				VerifiedPublicKeyCallback: func(ConnMetadata, PublicKey, ChallengeContext) (*Upstream, error) {
					verified++
					if offers == 1 {
						switch tc.name {
						case "verified":
							return nil, errors.New("verified callback rejected")
						case "handshake":
							// Unlike partial success, this leaves the original key cached.
							c, s := net.Pipe()
							s.Close()
							return &Upstream{Conn: c, ClientConfig: ClientConfig{HostKeyCallback: InsecureIgnoreHostKey()}}, nil
						case "upstream":
							c, _ := dialTrackedUpstream(t, &ServerConfig{
								PasswordCallback: func(ConnMetadata, []byte) (*Permissions, error) {
									return nil, errors.New("denied")
								},
							})
							return &Upstream{Conn: c, ClientConfig: ClientConfig{
								HostKeyCallback: InsecureIgnoreHostKey(), Auth: []AuthMethod{Password("wrong")},
							}}, nil
						}
					}
					return verifiedTestUpstream(t), nil
				},
				UpstreamAuthFailureCallback: func(_ ConnMetadata, method string, err error, _ ChallengeContext) {
					if method != "publickey" || err == nil {
						t.Errorf("unexpected upstream failure: %s %v", method, err)
					}
					failures++
				},
			}, tc.auth)
			if p == nil || offers != 2 || verified != tc.verified || failures != tc.upstreamFailures {
				t.Fatalf("authenticated = %t, offers = %d, verified = %d, upstream failures = %d", p != nil, offers, verified, failures)
			}
			if p.authFailures != tc.authFailures {
				t.Fatalf("auth failures = %d, want %d", p.authFailures, tc.authFailures)
			}
		})
	}
}

func TestPiperVerifiedPublicKeyChain(t *testing.T) {
	verified := false
	p := runPiperKeyAuth(t, &PiperConfig{
		NextAuthMethods: func(ConnMetadata, ChallengeContext) ([]string, error) {
			if verified {
				return []string{"password"}, nil
			}
			return []string{"publickey"}, nil
		},
		PublicKeyCallback: func(ConnMetadata, PublicKey, ChallengeContext) (*Upstream, error) {
			return nil, nil
		},
		VerifiedPublicKeyCallback: func(ConnMetadata, PublicKey, ChallengeContext) (*Upstream, error) {
			verified = true
			return nil, nil
		},
		PasswordCallback: func(ConnMetadata, []byte, ChallengeContext) (*Upstream, error) {
			return verifiedTestUpstream(t), nil
		},
	}, PublicKeys(testSigners["ed25519"]), Password("next"))
	if p == nil || !verified || p.authFailures != 0 {
		t.Fatal("verified key did not advance to password without a failure")
	}
}
