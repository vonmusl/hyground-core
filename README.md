# hyground-core

The dual-use Go module at the heart of [hyground](https://codeberg.org/vonmusl) —
*the cloud within your reach*. It is consumed two ways from one codebase:

- as an ordinary Go dependency by **hyground-server**, and
- as an Android `.aar` (via `gomobile bind`) by **hyground-android**.

It owns everything security-sensitive so neither the server CLI nor the Kotlin
UI ever touches a private key.

## Responsibilities

- **Identity** (`identity`) — an ed25519 keypair and a self-signed ed25519
  certificate, persisted with restrictive permissions. The identity is named by
  the SHA-256 of its certificate SPKI (its *fingerprint*).
- **mTLS** (`mtls`) — mutual TLS 1.3 with no CA: trust is a
  fingerprint allowlist (server) / pin (client). No passwords anywhere.
- **Data plane** (`internal/ygg`, `internal/wg`, `internal/dataplane`) —
  WireGuard (userspace) tunnelled over Yggdrasil. *Stubbed in Pass 1;
  implemented in Pass 2.*
- **Facade** (`bind/`) — a gomobile-safe surface (`*Core`) exposing tunnel
  control, an authenticated `Request`, and identity. Only string/[]byte/numeric/
  bool/error and callback interfaces cross the boundary.

## Architecture invariants

- Identity is decoupled from transport; trust lives in the app layer, not the
  Yggdrasil address.
- The private key never leaves this module.
- One data-plane technology (WireGuard) over every transport; the WireGuard
  endpoint is the server's Yggdrasil IPv6.
- Pure Go, `CGO_ENABLED=0`.

## Build & test

This repo pins its Go toolchain with [mise](https://mise.jdx.dev):

```sh
mise install      # installs the pinned Go
make build        # CGO_ENABLED=0 go build ./...
make test         # go test ./...
```

## Building the Android .aar

```sh
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile init
make aar          # -> hyground.aar
```

Copy `hyground.aar` into `hyground-android/app/libs/`. During the MVP,
**hyground-server** and the gomobile build consume this module via a local
`replace` directive pointing at this checkout.

## License

[AGPL-3.0](./LICENSE).

## Status

**Pass 1**: identity, mTLS, and the `bind/` facade are implemented and tested.
The data plane (Yggdrasil + WireGuard chaining) is stubbed; see the package
doc comments in `internal/ygg`, `internal/wg`, and `internal/dataplane`.
