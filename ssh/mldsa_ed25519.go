// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package ssh

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
)

const mldsa44Ed25519Label = "COMPSIG-MLDSA44-Ed25519-SHA512"

type mldsa44Ed25519PublicKey struct {
	mldsa   *mldsa.PublicKey
	ed25519 ed25519.PublicKey
}

func (k *mldsa44Ed25519PublicKey) Type() string {
	return KeyAlgoMLDSA44ED25519
}

func (k *mldsa44Ed25519PublicKey) bytes() []byte {
	return append(k.mldsa.Bytes(), k.ed25519...)
}

func (k *mldsa44Ed25519PublicKey) Marshal() []byte {
	return Marshal(struct {
		Name string
		Key  []byte
	}{k.Type(), k.bytes()})
}

func parseMLDSA44Ed25519(in []byte) (PublicKey, []byte, error) {
	var w struct {
		Key  []byte
		Rest []byte `ssh:"rest"`
	}
	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}
	size := mldsa.MLDSA44().PublicKeySize()
	if len(w.Key) != size+ed25519.PublicKeySize {
		return nil, nil, errors.New("ssh: invalid ML-DSA-44/Ed25519 public key length")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), w.Key[:size])
	if err != nil {
		return nil, nil, fmt.Errorf("ssh: invalid ML-DSA-44 public key: %w", err)
	}
	return &mldsa44Ed25519PublicKey{
		mldsa:   key,
		ed25519: bytes.Clone(w.Key[size:]),
	}, w.Rest, nil
}

// OpenSSH uses an empty composite context. ML-DSA additionally uses the
// composite label as its FIPS 204 context; Ed25519 signs M' directly.
func mldsa44Ed25519Message(data []byte) []byte {
	digest := sha512.Sum512(data)
	message := []byte("CompositeAlgorithmSignatures2025" + mldsa44Ed25519Label + "\x00")
	return append(message, digest[:]...)
}

func (k *mldsa44Ed25519PublicKey) Verify(data []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: signature type %q for key type %q", sig.Format, k.Type())
	}
	size := mldsa.MLDSA44().SignatureSize()
	if len(sig.Blob) != size+ed25519.SignatureSize {
		return errors.New("ssh: signature did not verify")
	}
	message := mldsa44Ed25519Message(data)
	if err := mldsa.Verify(k.mldsa, message, sig.Blob[:size],
		&mldsa.Options{Context: mldsa44Ed25519Label}); err != nil {
		return errors.New("ssh: signature did not verify")
	}
	if !ed25519.Verify(k.ed25519, message, sig.Blob[size:]) {
		return errors.New("ssh: signature did not verify")
	}
	return nil
}

func (k *mldsa44Ed25519PublicKey) CryptoPublicKey() crypto.PublicKey {
	return k
}

type mldsa44Ed25519PrivateKey struct {
	mldsa   *mldsa.PrivateKey
	ed25519 ed25519.PrivateKey
}

func (k *mldsa44Ed25519PrivateKey) Public() crypto.PublicKey {
	return &mldsa44Ed25519PublicKey{
		mldsa:   k.mldsa.PublicKey(),
		ed25519: k.ed25519.Public().(ed25519.PublicKey),
	}
}

func (k *mldsa44Ed25519PrivateKey) Sign(random io.Reader, data []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("ssh: ML-DSA-44/Ed25519 requires an unhashed message")
	}
	message := mldsa44Ed25519Message(data)
	sig, err := k.mldsa.Sign(random, message, &mldsa.Options{Context: mldsa44Ed25519Label})
	if err != nil {
		return nil, err
	}
	return append(sig, ed25519.Sign(k.ed25519, message)...), nil
}

type openSSHMLDSA44Ed25519PrivateKey struct {
	Pub     []byte
	Seeds   []byte
	Comment string
	Pad     []byte `ssh:"rest"`
}

func parseMLDSA44Ed25519PrivateKey(in []byte) (crypto.PrivateKey, error) {
	var w openSSHMLDSA44Ed25519PrivateKey
	if err := Unmarshal(in, &w); err != nil {
		return nil, err
	}
	if err := checkOpenSSHKeyPadding(w.Pad); err != nil {
		return nil, err
	}
	if len(w.Seeds) != mldsa.PrivateKeySize+ed25519.SeedSize {
		return nil, errors.New("ssh: invalid ML-DSA-44/Ed25519 private key length")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), w.Seeds[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	priv := &mldsa44Ed25519PrivateKey{
		mldsa:   key,
		ed25519: ed25519.NewKeyFromSeed(w.Seeds[mldsa.PrivateKeySize:]),
	}
	if !bytes.Equal(priv.Public().(*mldsa44Ed25519PublicKey).bytes(), w.Pub) {
		return nil, errors.New("ssh: public key does not match private key")
	}
	return priv, nil
}

func marshalMLDSA44Ed25519PrivateKey(key crypto.PrivateKey, comment string) ([]byte, []byte, error) {
	k, ok := key.(*mldsa44Ed25519PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("ssh: unsupported key type %T", key)
	}
	if k == nil || k.mldsa == nil || len(k.ed25519) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("ssh: invalid ML-DSA-44/Ed25519 private key")
	}
	pub := k.Public().(*mldsa44Ed25519PublicKey)
	priv := openSSHMLDSA44Ed25519PrivateKey{
		Pub:     pub.bytes(),
		Seeds:   append(k.mldsa.Bytes(), k.ed25519.Seed()...),
		Comment: comment,
	}
	return pub.Marshal(), Marshal(priv), nil
}
