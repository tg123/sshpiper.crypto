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
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

// This file implements the ssh-mldsa44-ed25519 composite signature algorithm
// of [SSH-MLDSA44-ED25519], as shipped by OpenSSH 10.6. It maps the
// COMPSIG-MLDSA44-Ed25519-SHA512 scheme of draft-ietf-lamps-pq-composite-sigs
// to SSH.
//
// [SSH-MLDSA44-ED25519]: https://datatracker.ietf.org/doc/html/draft-miller-sshm-composite-sigs

const (
	mldsa44Ed25519Prefix = "CompositeAlgorithmSignatures2025"
	mldsa44Ed25519Label  = "COMPSIG-MLDSA44-Ed25519-SHA512"

	mldsa44Ed25519PublicKeySize = mldsa.MLDSA44PublicKeySize + ed25519.PublicKeySize
	mldsa44Ed25519SeedSize      = mldsa.PrivateKeySize + ed25519.SeedSize
	mldsa44Ed25519SignatureSize = mldsa.MLDSA44SignatureSize + ed25519.SignatureSize
)

// mldsa44Ed25519KeyAlgos are the composite ML-DSA public key algorithms
// implemented by this package.
var mldsa44Ed25519KeyAlgos = []string{KeyAlgoMLDSA44Ed25519}

// mldsa44Ed25519CertAlgos are the certificate algorithms for the keys in
// mldsa44Ed25519KeyAlgos.
var mldsa44Ed25519CertAlgos = []string{CertAlgoMLDSA44Ed25519}

var errNotMLDSA44Ed25519Key = errors.New("ssh: not an ML-DSA-44+Ed25519 key")

// MLDSA44Ed25519PublicKey is an ssh-mldsa44-ed25519 composite public key.
type MLDSA44Ed25519PublicKey struct {
	mldsa *mldsa.PublicKey
	ed    ed25519.PublicKey
}

// NewMLDSA44Ed25519PublicKey decodes a composite public key from its raw
// encoding, the ML-DSA-44 public key followed by the Ed25519 public key.
func NewMLDSA44Ed25519PublicKey(encoding []byte) (*MLDSA44Ed25519PublicKey, error) {
	if len(encoding) != mldsa44Ed25519PublicKeySize {
		return nil, fmt.Errorf("ssh: invalid size %d for ML-DSA-44+Ed25519 public key", len(encoding))
	}
	mpk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), encoding[:mldsa.MLDSA44PublicKeySize])
	if err != nil {
		return nil, fmt.Errorf("ssh: invalid ML-DSA-44+Ed25519 public key: %v", err)
	}
	ed := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(ed, encoding[mldsa.MLDSA44PublicKeySize:])
	return &MLDSA44Ed25519PublicKey{mldsa: mpk, ed: ed}, nil
}

// Bytes returns the raw composite public key encoding.
func (pk *MLDSA44Ed25519PublicKey) Bytes() []byte {
	b := make([]byte, 0, mldsa44Ed25519PublicKeySize)
	b = append(b, pk.mldsa.Bytes()...)
	return append(b, pk.ed...)
}

// Equal reports whether pk and x are the same public key.
func (pk *MLDSA44Ed25519PublicKey) Equal(x crypto.PublicKey) bool {
	xx, ok := x.(*MLDSA44Ed25519PublicKey)
	if !ok || xx == nil || pk == nil {
		return false
	}
	return pk.mldsa.Equal(xx.mldsa) && pk.ed.Equal(xx.ed)
}

func (pk *MLDSA44Ed25519PublicKey) verify(message, sig []byte) error {
	if len(sig) != mldsa44Ed25519SignatureSize {
		return errors.New("ssh: signature did not verify")
	}
	mp := mldsa44Ed25519MessageRepresentative(message)
	mldsaOK := mldsa.Verify(pk.mldsa, mp, sig[:mldsa.MLDSA44SignatureSize], &mldsa.Options{Context: mldsa44Ed25519Label}) == nil
	edOK := ed25519.Verify(pk.ed, mp, sig[mldsa.MLDSA44SignatureSize:])
	if !mldsaOK || !edOK {
		return errors.New("ssh: signature did not verify")
	}
	return nil
}

// MLDSA44Ed25519PrivateKey is an ssh-mldsa44-ed25519 composite private key.
// It implements crypto.Signer; messages are signed directly, without
// pre-hashing by the caller.
type MLDSA44Ed25519PrivateKey struct {
	mldsa *mldsa.PrivateKey
	ed    ed25519.PrivateKey
	pub   *MLDSA44Ed25519PublicKey
}

// GenerateMLDSA44Ed25519Key generates a new composite private key using
// entropy from rand.
func GenerateMLDSA44Ed25519Key(rand io.Reader) (*MLDSA44Ed25519PrivateKey, error) {
	seed := make([]byte, mldsa44Ed25519SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, err
	}
	return NewMLDSA44Ed25519PrivateKey(seed)
}

// NewMLDSA44Ed25519PrivateKey decodes a composite private key from its
// 64-byte seed encoding, the ML-DSA-44 seed followed by the Ed25519 seed.
func NewMLDSA44Ed25519PrivateKey(seed []byte) (*MLDSA44Ed25519PrivateKey, error) {
	if len(seed) != mldsa44Ed25519SeedSize {
		return nil, fmt.Errorf("ssh: invalid size %d for ML-DSA-44+Ed25519 private key", len(seed))
	}
	msk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, fmt.Errorf("ssh: invalid ML-DSA-44+Ed25519 private key: %v", err)
	}
	ed := ed25519.NewKeyFromSeed(seed[mldsa.PrivateKeySize:])
	return &MLDSA44Ed25519PrivateKey{
		mldsa: msk,
		ed:    ed,
		pub: &MLDSA44Ed25519PublicKey{
			mldsa: msk.PublicKey(),
			ed:    ed.Public().(ed25519.PublicKey),
		},
	}, nil
}

// Bytes returns the 64-byte composite private key seed.
func (sk *MLDSA44Ed25519PrivateKey) Bytes() []byte {
	b := make([]byte, 0, mldsa44Ed25519SeedSize)
	b = append(b, sk.mldsa.Bytes()...)
	return append(b, sk.ed.Seed()...)
}

// Public returns the corresponding *MLDSA44Ed25519PublicKey.
func (sk *MLDSA44Ed25519PrivateKey) Public() crypto.PublicKey {
	return sk.pub
}

// Equal reports whether sk and x are the same private key.
func (sk *MLDSA44Ed25519PrivateKey) Equal(x crypto.PrivateKey) bool {
	xx, ok := x.(*MLDSA44Ed25519PrivateKey)
	if !ok || xx == nil || sk == nil {
		return false
	}
	return subtle.ConstantTimeCompare(sk.Bytes(), xx.Bytes()) == 1
}

// Sign signs message with an empty composite context. opts.HashFunc() must
// return zero. The io.Reader argument is ignored.
func (sk *MLDSA44Ed25519PrivateKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("ssh: ML-DSA-44+Ed25519 keys cannot sign pre-hashed messages")
	}
	mp := mldsa44Ed25519MessageRepresentative(message)
	msig, err := sk.mldsa.Sign(nil, mp, &mldsa.Options{Context: mldsa44Ed25519Label})
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 0, mldsa44Ed25519SignatureSize)
	sig = append(sig, msig...)
	return append(sig, ed25519.Sign(sk.ed, mp)...), nil
}

// mldsa44Ed25519MessageRepresentative returns
// M' = Prefix || Label || len(ctx) || ctx || SHA512(M) with an empty ctx, as
// required by [SSH-MLDSA44-ED25519], Section 4.2.
func mldsa44Ed25519MessageRepresentative(message []byte) []byte {
	h := sha512.Sum512(message)
	mp := make([]byte, 0, len(mldsa44Ed25519Prefix)+len(mldsa44Ed25519Label)+1+len(h))
	mp = append(mp, mldsa44Ed25519Prefix...)
	mp = append(mp, mldsa44Ed25519Label...)
	mp = append(mp, 0)
	return append(mp, h[:]...)
}

// mldsa44Ed25519PublicKey implements PublicKey for ssh-mldsa44-ed25519.
type mldsa44Ed25519PublicKey struct {
	key *MLDSA44Ed25519PublicKey
}

func (k *mldsa44Ed25519PublicKey) Type() string {
	return KeyAlgoMLDSA44Ed25519
}

func parseMLDSA44Ed25519(in []byte) (out PublicKey, rest []byte, err error) {
	var w struct {
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}
	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}
	key, err := NewMLDSA44Ed25519PublicKey(w.KeyBytes)
	if err != nil {
		return nil, nil, err
	}
	return &mldsa44Ed25519PublicKey{key: key}, w.Rest, nil
}

func (k *mldsa44Ed25519PublicKey) Marshal() []byte {
	w := struct {
		Name     string
		KeyBytes []byte
	}{
		KeyAlgoMLDSA44Ed25519,
		k.key.Bytes(),
	}
	return Marshal(&w)
}

func (k *mldsa44Ed25519PublicKey) Verify(b []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: signature type %q for key type %q", sig.Format, k.Type())
	}
	return k.key.verify(b, sig.Blob)
}

func (k *mldsa44Ed25519PublicKey) CryptoPublicKey() crypto.PublicKey {
	return k.key
}

// newMLDSA44Ed25519PublicKey returns a PublicKey wrapping key.
func newMLDSA44Ed25519PublicKey(key crypto.PublicKey) (PublicKey, error) {
	k, ok := key.(*MLDSA44Ed25519PublicKey)
	if !ok {
		return nil, errNotMLDSA44Ed25519Key
	}
	if k == nil || k.mldsa == nil || len(k.ed) != ed25519.PublicKeySize {
		return nil, errors.New("ssh: invalid ML-DSA-44+Ed25519 public key")
	}
	return &mldsa44Ed25519PublicKey{key: k}, nil
}

// openSSHMLDSA44Ed25519PrivateKey is the OpenSSH private key encoding of
// ssh-mldsa44-ed25519 keys, see ssh-mldsa-eddsa.c in OpenSSH.
type openSSHMLDSA44Ed25519PrivateKey struct {
	Pub     []byte
	Priv    []byte
	Comment string
	Pad     []byte `ssh:"rest"`
}

func parseOpenSSHMLDSA44Ed25519PrivateKey(rest []byte) (crypto.PrivateKey, error) {
	var key openSSHMLDSA44Ed25519PrivateKey
	if err := Unmarshal(rest, &key); err != nil {
		return nil, err
	}
	if err := checkOpenSSHKeyPadding(key.Pad); err != nil {
		return nil, err
	}
	pk, err := NewMLDSA44Ed25519PrivateKey(key.Priv)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pk.pub.Bytes(), key.Pub) {
		return nil, errors.New("ssh: public key does not match private key")
	}
	return pk, nil
}

// marshalOpenSSHMLDSA44Ed25519PrivateKey returns the key type, public key
// blob and private key fields for key, or ok == false if key is not an
// ML-DSA-44+Ed25519 key.
func marshalOpenSSHMLDSA44Ed25519PrivateKey(key crypto.PrivateKey, comment string) (keyType string, pubKey, rest []byte, ok bool) {
	k, ok := key.(*MLDSA44Ed25519PrivateKey)
	if !ok {
		return "", nil, nil, false
	}
	pub := k.pub.Bytes()
	pubKey = Marshal(struct {
		KeyType string
		Pub     []byte
	}{KeyAlgoMLDSA44Ed25519, pub})
	rest = Marshal(openSSHMLDSA44Ed25519PrivateKey{
		Pub:     pub,
		Priv:    k.Bytes(),
		Comment: comment,
	})
	return KeyAlgoMLDSA44Ed25519, pubKey, rest, true
}
