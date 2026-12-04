// Copyright 2026 Boshi Lian<farmer1992@gmail.com>. All rights reserved.
// this file is governed by MIT-license
//
// https://github.com/tg123/sshpiper
package ssh

import (
	"strings"
	"testing"
)

func TestPiperPublicKeyAuthAlgorithmsIgnoresUnsupported(t *testing.T) {
	var called bool

	c, err := dialPiper(&PiperConfig{
		PublicKeyAuthAlgorithms: []string{InsecureKeyAlgoDSA, "unknown-algo", KeyAlgoED25519},
		PublicKeyCallback: func(conn ConnMetadata, key PublicKey, challengeCtx ChallengeContext) (*Upstream, error) {
			s, err := dialUpstream(simpleEchoHandler, &ServerConfig{
				PasswordCallback: func(conn ConnMetadata, password []byte) (*Permissions, error) {
					called = true
					return nil, nil
				},
			}, t)

			return &Upstream{
				Conn: s,
				ClientConfig: ClientConfig{
					Auth:            []AuthMethod{Password("mypassword")},
					HostKeyCallback: InsecureIgnoreHostKey(),
				},
			}, err
		},
	}, nil, nil, t)
	if err != nil {
		t.Fatalf("connect dial to piper: %v", err)
	}

	_, _, _, err = NewClientConn(c, "", &ClientConfig{
		User:            "testuser",
		Auth:            []AuthMethod{PublicKeys(testSigners["ed25519"])},
		HostKeyCallback: InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	if !called {
		t.Fatal("upstream PasswordCallback not called")
	}
}

func TestPiperPublicKeyAuthAlgorithmsNoneSupported(t *testing.T) {
	c, s, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c.Close()
	defer s.Close()

	piper := &PiperConfig{
		PublicKeyAuthAlgorithms: []string{InsecureKeyAlgoDSA, "unknown-algo"},
	}
	piper.AddHostKey(testSigners["rsa"])

	_, err = NewSSHPiperConn(s, piper)
	if err == nil || !strings.Contains(err.Error(), "no supported public key authentication algorithms") {
		t.Fatalf("NewSSHPiperConn error = %v, want no supported algorithms", err)
	}
}
