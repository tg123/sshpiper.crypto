// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !go1.27 || fips140v1.0

package ssh

import (
	"crypto"
	"errors"
)

var mldsa44Ed25519KeyAlgos, mldsa44Ed25519CertAlgos []string

var errNotMLDSA44Ed25519Key = errors.New("ssh: not an ML-DSA-44+Ed25519 key")

func parseMLDSA44Ed25519(in []byte) (out PublicKey, rest []byte, err error) {
	return nil, nil, errMLDSAUnsupported
}

func newMLDSA44Ed25519PublicKey(key crypto.PublicKey) (PublicKey, error) {
	return nil, errNotMLDSA44Ed25519Key
}

func parseOpenSSHMLDSA44Ed25519PrivateKey(rest []byte) (crypto.PrivateKey, error) {
	return nil, errMLDSAUnsupported
}

func marshalOpenSSHMLDSA44Ed25519PrivateKey(key crypto.PrivateKey, comment string) (keyType string, pubKey, rest []byte, ok bool) {
	return "", nil, nil, false
}
