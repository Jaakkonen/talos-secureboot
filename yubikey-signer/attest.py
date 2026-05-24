#!/usr/bin/env python3
"""Verify a YubiKey PIV attestation chain and decode Yubico extensions.

Usage:
    attest.py <slot-9c-attest.crt> <slot-f9-intermediate.crt> \\
              <yubico-intermediate.pem> <yubico-root.pem> \\
              <iso-embedded-cert.pem>
"""
import hashlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def load(path):
    raw = open(path, 'rb').read()
    return (x509.load_pem_x509_certificate(raw)
            if b'BEGIN' in raw
            else x509.load_der_x509_certificate(raw))


def load_bundle(path):
    out, current = [], []
    for line in open(path).readlines():
        current.append(line)
        if 'END CERTIFICATE' in line:
            out.append(x509.load_pem_x509_certificate(''.join(current).encode()))
            current = []
    return out


def pubsha(c):
    return hashlib.sha256(
        c.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    ).hexdigest()


def cn(c):
    return c.subject.rfc4514_string()


PIN_POLICY = {1: 'never', 2: 'once', 3: 'always', 4: 'match-once', 5: 'matched'}
TOUCH_POLICY = {1: 'never', 2: 'always', 3: 'cached'}
FORM_FACTOR = {
    1: 'USB-A keychain', 2: 'USB-A nano',
    3: 'USB-C keychain', 4: 'USB-C nano',
    5: 'Lightning + USB-C', 6: 'USB-A Bio', 7: 'USB-C Bio',
}


def decode_yubico_exts(c):
    out = {}
    for ext in c.extensions:
        oid = ext.oid.dotted_string
        if not oid.startswith('1.3.6.1.4.1.41482.3.'):
            continue
        val = ext.value.value
        out[oid] = val
    print(f"  Yubico extensions on {cn(c)}:")
    for oid, val in out.items():
        suffix = oid.rsplit('.', 1)[-1]
        if suffix == '3' and len(val) == 3:
            print(f"    Firmware version: {val[0]}.{val[1]}.{val[2]}")
        elif suffix == '7':
            print(f"    Serial: {int.from_bytes(val, 'big')}")
        elif suffix == '8' and len(val) == 2:
            print(f"    PIN policy:    {PIN_POLICY.get(val[0], f'unknown({val[0]})')}")
            print(f"    Touch policy:  {TOUCH_POLICY.get(val[1], f'unknown({val[1]})')}")
        elif suffix == '9' and len(val) == 1:
            print(f"    Form factor:   {FORM_FACTOR.get(val[0], f'unknown({val[0]})')}")
        else:
            print(f"    {oid} = {val.hex()}")


def verify_signed_by(child, parent, what):
    parent.public_key().verify(
        child.signature,
        child.tbs_certificate_bytes,
        # Use the parent's hash algorithm from the cert's signature_hash_algorithm
        # then dispatch to RSA or ECDSA verify variant.
        **_verify_kwargs(child),
    )
    print(f"  ✓ {what}")


def _verify_kwargs(c):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec
    pub_type = type(c.public_key())  # of parent — but child sig is verified against parent
    # Actually: verify that child.signature was made over child.tbs_certificate_bytes
    # using the parent's public key. RSA vs ECDSA depends on the parent's key type,
    # not the child's — handled by caller.
    raise NotImplementedError


def verify_chain(child, parent, what):
    from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec
    pub = parent.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(
            child.signature,
            child.tbs_certificate_bytes,
            padding.PKCS1v15(),
            child.signature_hash_algorithm,
        )
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(
            child.signature,
            child.tbs_certificate_bytes,
            ec.ECDSA(child.signature_hash_algorithm),
        )
    else:
        raise SystemExit(f"unsupported parent key type {type(pub).__name__}")
    print(f"  ✓ {what}")


def main():
    if len(sys.argv) != 6:
        print(__doc__)
        sys.exit(2)

    attest_9c = load(sys.argv[1])
    f9_inter = load(sys.argv[2])
    bundle = load_bundle(sys.argv[3])
    root = load(sys.argv[4])
    iso_cert = load(sys.argv[5])

    print("== Cert chain ==")
    print(f"  Slot 9c attestation: {cn(attest_9c)}")
    print(f"      issuer:          {attest_9c.issuer.rfc4514_string()}")
    print(f"  F9 intermediate:     {cn(f9_inter)}")
    print(f"      issuer:          {f9_inter.issuer.rfc4514_string()}")
    print(f"  Yubico bundle has {len(bundle)} intermediate(s); root: {cn(root)}")
    print()

    # Walk the chain, picking the next bundle intermediate by matching DN.
    chain = [attest_9c, f9_inter]
    cur = f9_inter
    while cur.issuer != root.subject:
        nxt = next((c for c in bundle if c.subject == cur.issuer), None)
        if nxt is None:
            sys.exit(f"no intermediate found for issuer {cur.issuer.rfc4514_string()}")
        chain.append(nxt)
        cur = nxt
    chain.append(root)

    print("  Resolved chain:")
    for i, c in enumerate(chain):
        print(f"    [{i}] {cn(c)}")
    print()

    print("== Chain signature verification ==")
    for i in range(len(chain) - 1):
        verify_chain(chain[i], chain[i + 1],
                     f"[{i}] signed by [{i + 1}] {cn(chain[i + 1])}")
    print()

    print("== Pubkey identity (the proof that ISO signatures came from this YubiKey slot) ==")
    a = pubsha(attest_9c)
    b = pubsha(iso_cert)
    print(f"  slot-9c-attest pubkey  SHA-256: {a}")
    print(f"  ISO embedded cert      SHA-256: {b}")
    print(f"  match: {a == b}")
    if a != b:
        sys.exit("MISMATCH — the cert in the ISO was NOT signed against the same YubiKey slot")
    print()

    print("== Slot 9c origin / policy attestation ==")
    decode_yubico_exts(attest_9c)


if __name__ == '__main__':
    main()
