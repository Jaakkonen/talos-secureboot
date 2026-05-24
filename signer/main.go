// Software-RSA signer that speaks the Talos signerproto wire protocol.
// For testing only — the key is on disk, not in an HSM.
//
// Expects the following files at fixed paths (mounted into the container):
//
//	/keys/signing.key   PEM-encoded PKCS#1 RSA private key
//	/keys/signing.crt   PEM-encoded X.509 certificate
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v4"
)

func keyPath() string  { return filepath.Join(rootDir(), "keys", "signing.key") }
func certPath() string { return filepath.Join(rootDir(), "keys", "signing.crt") }

// rootDir returns the directory the signer binary lives in. The imager
// extracts the signer OCI image rootfs into a tempdir and exec()s the binary
// from there, so absolute paths into the signer image won't work — paths
// must be resolved relative to the running executable.
func rootDir() string {
	exe, err := os.Executable()
	if err != nil {
		fail("os.Executable: %v", err)
	}

	return filepath.Dir(exe)
}

type signRequest struct {
	Digest []byte `yaml:"digest"`
	Hash   string `yaml:"hash"`
	Scheme string `yaml:"scheme"`
}

type signResponse struct {
	Signature []byte `yaml:"signature"`
}

type certResponse struct {
	CertPEM []byte `yaml:"certPEM"`
}

type pubKeyResponse struct {
	PubKeyPEM []byte `yaml:"pubKeyPEM"`
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: signer <get-cert|get-pubkey|sign>")
	}

	switch os.Args[1] {
	case "get-cert":
		cmdGetCert()
	case "get-pubkey":
		cmdGetPubKey()
	case "sign":
		cmdSign()
	default:
		fail("unknown subcommand %q", os.Args[1])
	}
}

func cmdGetCert() {
	pemBytes, err := os.ReadFile(certPath())
	mustOK(err, "read cert")

	out, err := yaml.Marshal(certResponse{CertPEM: pemBytes})
	mustOK(err, "marshal certResponse")

	_, err = os.Stdout.Write(out)
	mustOK(err, "write stdout")
}

func cmdGetPubKey() {
	key := loadKey()

	derPub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	mustOK(err, "marshal pubkey")

	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derPub})

	out, err := yaml.Marshal(pubKeyResponse{PubKeyPEM: pubPEM})
	mustOK(err, "marshal pubKeyResponse")

	_, err = os.Stdout.Write(out)
	mustOK(err, "write stdout")
}

func cmdSign() {
	body, err := io.ReadAll(os.Stdin)
	mustOK(err, "read stdin")

	var req signRequest
	mustOK(yaml.Unmarshal(body, &req), "unmarshal SignRequest")

	hash, err := hashFromName(req.Hash)
	mustOK(err, "hash")

	key := loadKey()

	var sig []byte
	switch req.Scheme {
	case "RSA-PKCS1v15", "":
		sig, err = rsa.SignPKCS1v15(rand.Reader, key, hash, req.Digest)
	case "RSA-PSS":
		sig, err = rsa.SignPSS(rand.Reader, key, hash, req.Digest, nil)
	default:
		fail("unsupported scheme %q", req.Scheme)
	}
	mustOK(err, "sign")

	fmt.Fprintf(os.Stderr, "signed %s digest (%d bytes) with %s\n", req.Hash, len(req.Digest), req.Scheme)

	out, err := yaml.Marshal(signResponse{Signature: sig})
	mustOK(err, "marshal SignResponse")

	_, err = os.Stdout.Write(out)
	mustOK(err, "write stdout")
}

func loadKey() *rsa.PrivateKey {
	pemBytes, err := os.ReadFile(keyPath())
	mustOK(err, "read key")

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		fail("could not decode PEM key")
	}

	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k
	}

	pk, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	mustOK(err, "parse key (tried PKCS1 and PKCS8)")

	rsaKey, ok := pk.(*rsa.PrivateKey)
	if !ok {
		fail("key is not RSA: %T", pk)
	}

	return rsaKey
}

func hashFromName(name string) (crypto.Hash, error) {
	switch name {
	case "SHA256", "":
		return crypto.SHA256, nil
	case "SHA384":
		return crypto.SHA384, nil
	case "SHA512":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported hash %q", name)
	}
}

func mustOK(err error, what string) {
	if err == nil {
		return
	}
	fail("%s: %v", what, err)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "signer: "+format+"\n", args...)
	os.Exit(1)
}
