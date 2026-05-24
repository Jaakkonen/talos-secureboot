#!/usr/bin/env bash
# Run the Talos imager against the real YubiKey signer.
#
# Will prompt once for your PIV PIN, then call the imager which performs
# ~8 sign operations against slot 9c. Each one needs a YubiKey touch
# (your slot has touch-policy=always per your earlier note).
set -euo pipefail

cd "$(dirname "$0")"

mkdir -p _out

read -rsp "YubiKey PIV PIN: " YUBIKEY_PIN
echo
export YUBIKEY_PIN

echo "Starting imager. Tap your YubiKey when prompted (~8 times)..."
echo

docker run --rm -t \
  -v "$PWD/_out:/out" \
  -v "$PWD/yubikey-signer/oci-layout:/oci/signer:ro" \
  -v /run/pcscd/pcscd.comm:/run/pcscd/pcscd.comm \
  -e YUBIKEY_PIN \
  talos-imager:feat-signer \
  secureboot-iso \
  --secureboot-signer-image=/oci/signer \
  --pcr-signer-image=/oci/signer
