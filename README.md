# Go Cryptography

[![Go Reference](https://pkg.go.dev/badge/golang.org/x/crypto.svg)](https://pkg.go.dev/golang.org/x/crypto)

This repository holds supplementary Go cryptography packages.

## sshpiper SSH extensions

With Go 1.27 or newer, the `ssh` package supports OpenSSH's
`ssh-mldsa44-ed25519` composite signatures and `ssh-mldsa44-ed25519-cert`
certificates. Both ML-DSA-44 and Ed25519 signatures must verify. This is
distinct from the standalone `ssh-mldsa-44` algorithm.

OpenSSH private keys, including passphrase-encrypted keys, can be loaded
with `ssh.ParsePrivateKey` or `ssh.ParsePrivateKeyWithPassphrase` and
written with `ssh.MarshalPrivateKey` or `ssh.MarshalPrivateKeyWithPassphrase`.
Generate keys using OpenSSH 10.6 or newer: `ssh-keygen -t mldsa44-ed25519`.
The composite algorithms are appended to the default host-key and public-key
authentication lists, preserving existing host-key preferences. Builds with
older Go versions or the `fips140v1.0` tag do not advertise these algorithms
and return an unsupported error when parsing their keys.

## Report Issues / Send Patches

This repository uses Gerrit for code changes. To learn how to submit changes to
this repository, see https://go.dev/doc/contribute.

The git repository is https://go.googlesource.com/crypto.

The main issue tracker for the crypto repository is located at
https://go.dev/issues. Prefix your issue with "x/crypto:" in the
subject line, so it is easy to find.

Note that contributions to the cryptography package receive additional scrutiny
due to their sensitive nature. Patches may take longer than normal to receive
feedback.
