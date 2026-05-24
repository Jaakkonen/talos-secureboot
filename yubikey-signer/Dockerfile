# YubiKey PIV signerd for the Talos imager.
#
# Build context must be the *parent* directory of `yubikey-signer/` and
# `talos/` so the Dockerfile can COPY from both:
#
#     docker build -f yubikey-signer/Dockerfile -t talos-yubikey-signerd:test .
#
# Implements signerapi.SignerService over a Unix domain socket. One piv-go
# session for the lifetime of the daemon — one PIN entry, no per-op spawn.
FROM golang:1.26-alpine AS build

RUN apk add --no-cache build-base pcsc-lite-dev

# Layout:
#   /src/yubikey-signer    — source we're building
#   /src/talos             — needed for the `replace` in yubikey-signer/go.mod
WORKDIR /src
COPY yubikey-signer /src/yubikey-signer
COPY talos/pkg/machinery /src/talos/pkg/machinery

WORKDIR /src/yubikey-signer
RUN go mod download

RUN CGO_ENABLED=1 \
    go build \
        -tags=osusergo,netgo \
        -ldflags='-s -w' \
        -trimpath \
        -o /signerd .

FROM alpine:3
RUN apk add --no-cache pcsc-lite-libs
COPY --from=build /signerd /usr/local/bin/signerd
VOLUME /run/signerd
ENTRYPOINT ["/usr/local/bin/signerd"]
CMD ["--listen=unix:///run/signerd/signer.sock", "--slot=9c"]
