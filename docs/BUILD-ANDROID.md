# Building the Android `.aar`

`gomobile bind` cross-compiles the `bind/` facade into `hyground.aar` (a Java
`classes.jar` plus `libgojni.so` for `arm64-v8a`, `armeabi-v7a`, `x86`,
`x86_64`). The Go code is compiled by the native Go toolchain; the Android NDK's
**clang** is used as the cgo C compiler and per-ABI linker.

Verified toolchain: JDK 21, Android SDK `platforms;android-35` +
`build-tools;35.0.0`, NDK `27.2.12479018`, `gomobile`/`gobind` from
`golang.org/x/mobile`.

```sh
export ANDROID_HOME=$HOME/android-sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.2.12479018
go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest
go get golang.org/x/mobile/bind          # add x/mobile to the module
make aar                                  # -> hyground.aar
cp hyground.aar ../hyground-android/app/libs/
```

To validate just the binding surface on any host (no NDK needed):

```sh
gobind -lang=go,java -outdir=/tmp/gobindout ./bind   # generates Core/Bind/... Java
```

## Host architecture

The Android NDK ships host toolchains for **linux-x86_64** and macOS only —
there is no linux-aarch64 NDK. So:

- **On an x86_64 Linux or macOS host**, the steps above work directly.
- **On a linux/arm64 host** (e.g. a Raspberry Pi running Void), the x86_64 NDK
  clang must run under user-mode emulation. This repo's `.aar` has been built
  this way; the exact setup is below.

## Building on linux/arm64 via qemu user emulation

clang spawns its frontend (`cc1`) and linker (`ld.lld`) as separate x86_64
processes, so transparent `binfmt_misc` registration (not per-invocation
wrapping) is required.

1. **Install the x86_64 emulator** (Void): `doas xbps-install -Sy qemu-user-amd64`
   (provides `/usr/bin/qemu-x86_64`, a static aarch64 binary).

2. **Register binfmt_misc with the fix-binary (`F`) flag** (needs root; the
   running kernel must have the `binfmt_misc` module):

   ```sh
   doas modprobe binfmt_misc
   doas mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc   # if not mounted
   # magic/mask from /usr/share/binfmts/qemu-x86_64; flags OCF (F = fix-binary):
   printf '%s' ':qemu-x86_64:M::\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00:\xff\xff\xff\xff\xff\xfe\xfe\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-x86_64:OCF' \
       | doas tee /proc/sys/fs/binfmt_misc/register >/dev/null
   ```

3. **Assemble an x86_64 glibc sysroot** for qemu (the NDK clang/lld are
   dynamically linked against glibc + libgcc + zlib + libxml2):

   ```sh
   SYS=$HOME/x86_64-sysroot
   mkdir -p "$SYS/var/db/xbps/keys" && cp /var/db/xbps/keys/* "$SYS/var/db/xbps/keys/"
   XBPS_ARCH=x86_64 xbps-install -y -S \
     -R https://repo-default.voidlinux.org/current -r "$SYS" \
     glibc libgcc zlib libxml2
   ln -sfn usr/lib "$SYS/lib64"; ln -sfn usr/lib "$SYS/lib"   # loader at /lib64
   ```

4. **Patch gomobile** for the arm64 host (upstream panics with
   "unsupported GOARCH: arm64" when choosing the NDK host dir). In
   `cmd/gomobile/env.go`, `archNDK()`, make the `arm64` case return `x86_64`
   (the emulated host toolchain), then `go build -o ~/bin/gomobile ./cmd/gomobile`.

5. **Build** with the sysroot on the environment so the emulated clang resolves
   its libraries:

   ```sh
   export QEMU_LD_PREFIX=$HOME/x86_64-sysroot
   export LD_LIBRARY_PATH=/usr/lib       # guest path; qemu maps it into the sysroot
   export ANDROID_HOME=$HOME/android-sdk ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.2.12479018
   ~/bin/gomobile bind -target=android -androidapi 24 -o hyground.aar ./bind
   ```

   Expect ~15 minutes (the cgo C compiles and per-ABI links run under emulation;
   the bulk Go compilation is native).
