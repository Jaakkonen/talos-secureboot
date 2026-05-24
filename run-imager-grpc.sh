#!/usr/bin/env bash
# Run the Talos imager against the gRPC YubiKey signerd.
#
# Steps:
#   1. Free the YubiKey from any scdaemon exclusive lock.
#   2. Start signerd as a long-lived sidecar container.
#   3. Run the imager pointing at signerd's Unix socket.
#   4. Stop signerd cleanly.
#
# Will prompt once for your PIV PIN, then ~7 YubiKey touches during signing.
set -euo pipefail

cd "$(dirname "$0")"

mkdir -p _out _signerd-run

read -rsp "YubiKey PIV PIN: " YUBIKEY_PIN
echo
export YUBIKEY_PIN

# Make sure scdaemon isn't holding the card; harmless if it isn't.
gpgconf --kill scdaemon || true

# Stop any prior signerd container.
docker rm -f signerd 2>/dev/null || true

echo "Starting signerd…"
docker run -d --name signerd \
  -v "$PWD/_signerd-run:/run/signerd" \
  -v /run/pcscd/pcscd.comm:/run/pcscd/pcscd.comm \
  -e YUBIKEY_PIN \
  talos-yubikey-signerd:test

# Wait for the socket to appear.
for _ in {1..30}; do
  [[ -S "$PWD/_signerd-run/signer.sock" ]] && break
  sleep 0.2
done

if ! [[ -S "$PWD/_signerd-run/signer.sock" ]]; then
  echo "signerd never created its socket; container logs:"
  docker logs signerd
  docker rm -f signerd
  exit 1
fi

echo "signerd ready. Streaming its logs so 'tap your YubiKey' prompts appear live."
echo

# Stream signerd stderr to this terminal in real-time so the operator sees
# each "tap your YubiKey now" line before signerd blocks on the touch.
docker logs -f signerd 2>&1 | sed 's/^/[signerd] /' &
LOGGER_PID=$!

cleanup() {
  kill "$LOGGER_PID" 2>/dev/null || true
  docker rm -f signerd >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run --rm -t \
  -v "$PWD/_out:/out" \
  -v "$PWD/_signerd-run:/run/signerd:ro" \
  talos-imager:feat-signerd \
  secureboot-iso \
  --secureboot-signer-address=unix:///run/signerd/signer.sock \
  --pcr-signer-address=unix:///run/signerd/signer.sock

echo
echo "ISO ready at $PWD/_out/metal-amd64-secureboot.iso"
