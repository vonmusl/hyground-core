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
- **Data plane** (`internal/ygg`, `internal/wg`, `internal/dataplane`,
  `internal/netstack`) — WireGuard (userspace) tunnelled over Yggdrasil, fully
  in-process: a gVisor netstack over the Yggdrasil L3 stream (`ipv6rwc`) plus a
  custom wireguard-go `conn.Bind` whose UDP endpoint is the peer's Yggdrasil
  IPv6. Two cores establish the tunnel and pass traffic with no OS tun.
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
export ANDROID_HOME=$HOME/android-sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.2.12479018
go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest
go get golang.org/x/mobile/bind          # add x/mobile to the module
make aar                                  # -> hyground.aar (all four ABIs)
cp hyground.aar ../hyground-android/app/libs/
```

The Android NDK has no linux/arm64 host toolchain, so on an arm64 host (e.g. a
Raspberry Pi) the build runs the x86_64 NDK clang under qemu user emulation —
this `.aar` was built that way. Full instructions for both x86_64 and arm64
hosts, plus a no-NDK binding-surface check with `gobind`, are in
[docs/BUILD-ANDROID.md](docs/BUILD-ANDROID.md).

During the MVP, **hyground-server** and the gomobile build consume this module
via a local `replace` directive pointing at this checkout.

## License

[AGPL-3.0](./LICENSE).

## Status

- **Pass 1** (done): identity, mTLS, and the `bind/` facade.
- **Pass 2** (done): the Yggdrasil + WireGuard data plane. Embeds
  `yggdrasil-go` and `wireguard-go`; chains WireGuard over Yggdrasil in
  userspace via a gVisor netstack over `ipv6rwc` and a custom `conn.Bind`. The
  integration test (`internal/dataplane`) stands up two cores and passes TCP
  traffic through the inner tunnel — the Pass-2 definition of done.
- **Pass 3** (done): the `bind/` facade is wired to a real client tunnel
  (`internal/client` brings up Yggdrasil + the WireGuard tunnel from the
  VpnService fd), with WireGuard key persistence and route-mode AllowedIPs.
  `make aar` produces `hyground.aar` with all four ABIs and the
  `Core`/`Bind`/`SocketProtector`/`StatusListener` Java classes (built and
  verified on a linux/arm64 host via qemu emulation; see
  [docs/BUILD-ANDROID.md](docs/BUILD-ANDROID.md)).
- **Pass 4** (next): Android VpnService end-to-end + Compose UI on a device.
