# yubikey-signer

A drop-in replacement for Talos's `signerd` that delegates RSA signing to a
YubiKey PIV slot over gRPC. Used by `imager` to sign UKIs (and anything else
the Talos signer protocol covers) without the private key ever leaving the
token.

## What's in here

| File | Purpose |
|---|---|
| `main.go` | gRPC server. Implements `signerapi.SignerService` against a PIV slot. |
| `attest.py` | Offline verifier. Walks a YubiKey attestation chain and proves the cert embedded in a signed ISO came from a specific YubiKey slot. |
| `Dockerfile` | Builds the server into an OCI image consumable by `imager`. |
| `yubico-intermediate.pem` | Yubico's PIV intermediate CA bundle (public). |
| `yubico-piv-root.pem` | Yubico's PIV root CA (public). |

The two checked-in PEMs are Yubico's public CA material — identical for every
user of that PKI. They're committed only so `attest.py` works out of the box.
If you don't trust the copies here, refetch them (see below) and diff.

## Running the signer (no files required)

The Go server reads its signing certificate directly from the YubiKey at
startup. It needs no PEM or CRT files on disk — only:

- A YubiKey reachable via PC/SC (`pcscd` running, `ykman list` works).
- `YUBIKEY_PIN` in the environment.
- A keypair already generated in the chosen slot (default `9c`) with a cert
  loaded for it.

```sh
export YUBIKEY_PIN=123456
./yubikey-signer --listen unix:///run/signerd/signer.sock --slot 9c
```

Flags: `--slot` (`9a`/`9c`/`9d`/`9e`), `--serial` (pin to a specific YubiKey
when more than one is plugged in).

## Provisioning the YubiKey slot

Generate the keypair, set a self-signed cert on the slot, and confirm:

```sh
# Generate RSA-2048 on slot 9c with touch-on-sign policy.
ykman piv keys generate \
    --algorithm RSA2048 \
    --pin-policy ONCE \
    --touch-policy ALWAYS \
    9c slot9c-pub.pem

# Self-signed cert covering that pubkey — required so the slot has a cert
# the Go server can read at startup.
ykman piv certificates generate \
    --subject "CN=talos-secureboot signer" \
    9c slot9c-pub.pem
```

Replace the self-signed cert with one chained to your own CA at any point;
the signer doesn't care about chain validity, only that *some* cert is loaded
on the slot.

## Running `attest.py` (verifying a signed ISO came from your YubiKey)

`attest.py` answers a single question: *"Was the cert embedded in this Talos
ISO signed by the same physical YubiKey slot I'm holding?"* It needs five
files. Three are device-specific and must be produced on the machine that has
the YubiKey; two are the checked-in Yubico CAs; one comes from the ISO.

```text
attest.py  slot-9c-attest.crt \
           slot-f9-intermediate.crt \
           yubico-intermediate.pem \
           yubico-piv-root.pem \
           iso-embedded.pem
```

### Producing the device-specific inputs

```sh
# 1. Attestation cert for slot 9c — signed by the F9 intermediate, proves the
#    keypair was generated on-device and never exported.
ykman piv keys attest 9c slot-9c-attest.crt

# 2. The F9 attestation intermediate — burned in at manufacture, signed by
#    Yubico's PIV intermediate CA.
ykman piv certificates export f9 slot-f9-intermediate.crt
```

### Extracting the ISO-embedded cert

The Talos imager bakes the signing cert into the ISO. Pull it back out:

```sh
# Mount or extract the ISO, then grab the cert the bootloader will verify
# against. Path/name depends on your imager config; for a UKI build it's
# typically the uki-signing cert in the EFI keys directory:
cp iso-extract/EFI/keys/uki-signing-cert.der iso-embedded.der
openssl x509 -in iso-embedded.der -inform DER -out iso-embedded.pem
```

### (Optional) Refetching the Yubico CAs

The two `yubico-*.pem` files in this directory came from Yubico's PKI
distribution. To reproduce them from scratch:

```sh
# PIV root CA
curl -fsSLo yubico-piv-root.pem \
    https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem

# PIV intermediate bundle (the F9 intermediate's issuer chain up to the root)
curl -fsSLo yubico-intermediate.pem \
    https://developers.yubico.com/PKI/yubico-intermediate.pem
```

URLs and exact filenames have changed historically; check
<https://developers.yubico.com/PIV/> if either 404s.

## What `attest.py` actually proves

A successful run gives you, in order:

1. **Chain signature validity** — every cert in `[slot-9c-attest, F9-intermediate,
   …yubico-intermediates…, yubico-root]` is signed by the next one up.
2. **Pubkey identity match** — the public key inside `slot-9c-attest.crt` is
   byte-identical to the public key in the cert embedded in the ISO. This is
   the load-bearing check: it ties the signed artifact back to a specific
   on-device keypair.
3. **Slot 9c attestation extensions** — firmware version, serial, PIN/touch
   policy, form factor. These are extracted from the Yubico OIDs under
   `1.3.6.1.4.1.41482.3.*` in the attestation cert.

If step 2 mismatches, the ISO was not signed by the YubiKey you're holding,
regardless of how clean the chain looks.

## License

See repository root.
