// YubiKey signerapi.SignerService gRPC server.
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/go-piv/piv-go/v2/piv"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/siderolabs/talos/pkg/machinery/api/signer"
)

func main() {
	listenFlag := flag.String("listen", "unix:///run/signerd/signer.sock",
		"address to listen on, e.g. unix:///run/signerd/signer.sock")
	slotFlag := flag.String("slot", "9c", "PIV slot (9a/9c/9d/9e)")
	serialFlag := flag.Uint("serial", 0, "YubiKey serial to select (0 = pick first found)")

	flag.Parse()

	if err := run(*listenFlag, *slotFlag, uint32(*serialFlag)); err != nil {
		log.Fatalf("yubikey-signerd: %v", err)
	}
}

func run(listenAddr, slotName string, serial uint32) error {
	pin := os.Getenv("YUBIKEY_PIN")
	if pin == "" {
		return errors.New("YUBIKEY_PIN environment variable must be set")
	}

	pivSlot, err := slotByName(slotName)
	if err != nil {
		return err
	}

	yk, err := openYK(serial)
	if err != nil {
		return err
	}
	defer yk.Close() //nolint:errcheck

	cert, err := yk.Certificate(pivSlot)
	if err != nil {
		return fmt.Errorf("read certificate from slot %s: %w", slotName, err)
	}

	if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
		return fmt.Errorf("slot %s key is not RSA (got %T)", slotName, cert.PublicKey)
	}

	srv := &server{yk: yk, slot: pivSlot, slotName: slotName, pin: pin, cert: cert}

	socketPath, err := parseListenAddress(listenAddr)
	if err != nil {
		return err
	}

	_ = os.Remove(socketPath)

	lis, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddr, err)
	}

	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = lis.Close()

		return fmt.Errorf("chmod socket: %w", err)
	}

	defer os.Remove(socketPath) //nolint:errcheck

	grpcSrv := grpc.NewServer()
	signer.RegisterSignerServiceServer(grpcSrv, srv)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	go func() {
		<-ctx.Done()
		grpcSrv.GracefulStop()
	}()

	log.Printf("serving on %s (slot %s, %s)", listenAddr, slotName, cert.Subject)

	if err := grpcSrv.Serve(lis); err != nil {
		return fmt.Errorf("serve: %w", err)
	}

	return nil
}

type server struct {
	signer.UnimplementedSignerServiceServer

	yk       *piv.YubiKey
	slot     piv.Slot
	slotName string
	pin      string
	cert     *x509.Certificate
	mu       sync.Mutex
}

func (s *server) GetCertificate(_ context.Context, _ *emptypb.Empty) (*signer.CertificateResponse, error) {
	return &signer.CertificateResponse{
		CertPem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.cert.Raw}),
	}, nil
}

func (s *server) GetPublicKey(_ context.Context, _ *emptypb.Empty) (*signer.PublicKeyResponse, error) {
	pubDER, err := x509.MarshalPKIXPublicKey(s.cert.PublicKey)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal pubkey: %v", err)
	}

	return &signer.PublicKeyResponse{
		PubKeyPem: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
	}, nil
}

func (s *server) Sign(_ context.Context, req *signer.SignRequest) (*signer.SignResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	hash, err := mapHash(req.Hash)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}

	var opts crypto.SignerOpts
	switch req.Scheme {
	case signer.Scheme_SCHEME_RSA_PKCS1V15, signer.Scheme_SCHEME_UNSPECIFIED:
		opts = hash
	case signer.Scheme_SCHEME_RSA_PSS:
		opts = &rsa.PSSOptions{Hash: hash}
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown scheme %v", req.Scheme)
	}

	priv, err := s.yk.PrivateKey(s.slot, s.cert.PublicKey, piv.KeyAuth{PIN: s.pin})
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "open slot key: %v", err)
	}

	cs, ok := priv.(crypto.Signer)
	if !ok {
		return nil, status.Errorf(codes.Internal, "slot key does not implement crypto.Signer (got %T)", priv)
	}

	log.Printf("tap your YubiKey now (slot %s, %s/%s, %d-byte digest)",
		s.slotName, req.Hash, req.Scheme, len(req.Digest))

	sig, err := cs.Sign(rand.Reader, req.Digest, opts)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "sign: %v", err)
	}

	return &signer.SignResponse{Signature: sig}, nil
}

func openYK(wantSerial uint32) (*piv.YubiKey, error) {
	cards, err := piv.Cards()
	if err != nil {
		return nil, fmt.Errorf("list smartcards: %w", err)
	}

	for _, card := range cards {
		if !strings.Contains(strings.ToLower(card), "yubikey") {
			continue
		}

		yk, err := piv.Open(card)
		if err != nil {
			log.Printf("skip %q: %v", card, err)

			continue
		}

		if wantSerial != 0 {
			s, err := yk.Serial()
			if err != nil || s != wantSerial {
				_ = yk.Close()

				continue
			}
		}

		return yk, nil
	}

	return nil, fmt.Errorf("no YubiKey found (cards seen: %v)", cards)
}

func slotByName(name string) (piv.Slot, error) {
	switch strings.ToLower(name) {
	case "9a":
		return piv.SlotAuthentication, nil
	case "9c":
		return piv.SlotSignature, nil
	case "9d":
		return piv.SlotKeyManagement, nil
	case "9e":
		return piv.SlotCardAuthentication, nil
	default:
		return piv.Slot{}, fmt.Errorf("unknown slot %q (want 9a/9c/9d/9e)", name)
	}
}

func mapHash(h signer.Hash) (crypto.Hash, error) {
	switch h {
	case signer.Hash_HASH_SHA256, signer.Hash_HASH_UNSPECIFIED:
		return crypto.SHA256, nil
	case signer.Hash_HASH_SHA384:
		return crypto.SHA384, nil
	case signer.Hash_HASH_SHA512:
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported hash %v", h)
	}
}

func parseListenAddress(s string) (string, error) {
	if !strings.HasPrefix(s, "unix://") {
		return "", fmt.Errorf("--listen must use unix:// scheme, got %q", s)
	}

	return strings.TrimPrefix(s, "unix://"), nil
}

