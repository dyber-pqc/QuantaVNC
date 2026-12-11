#!/usr/bin/env bash
# Build a GnuTLS with hybrid ML-KEM key exchange (X25519-MLKEM768,
# SECP256R1-MLKEM768, SECP384R1-MLKEM1024) and install it into PREFIX,
# together with the nettle and leancrypto it needs. Ubuntu 24.04's GnuTLS
# (3.8.3) has no ML-KEM, so without this the PQTLS and PQX509 types never
# negotiate a post-quantum group in CI.
#
# Same versions and checksums as the QuantaVirt QEMU build
# (dyber-pqc/qemu, configs/quantavirt/profile.sh). A tarball whose
# checksum differs is refused.
#
# Usage: build-pqtls.sh PREFIX [WORKDIR]

set -euo pipefail

NETTLE_VERSION=3.10.2
NETTLE_URL="https://ftp.gnu.org/gnu/nettle/nettle-${NETTLE_VERSION}.tar.gz"
NETTLE_SHA256=fe9ff51cb1f2abb5e65a6b8c10a92da0ab5ab6eaf26e7fc2b675c45f1fb519b5

LEANCRYPTO_VERSION=1.9.1
LEANCRYPTO_URL="https://github.com/smuellerDD/leancrypto/archive/refs/tags/v${LEANCRYPTO_VERSION}.tar.gz"
LEANCRYPTO_SHA256=c3fe73e0e164d69e8c88c64b1649513f8e4f41c2f541614a9c4298f6368aa194

GNUTLS_VERSION=3.8.14
GNUTLS_URL="https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-${GNUTLS_VERSION}.tar.xz"
GNUTLS_SHA256=7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a

prefix=${1:?usage: build-pqtls.sh PREFIX [WORKDIR]}
work=${2:-$(mktemp -d)}
jobs=${JOBS:-$(nproc)}
mkdir -p "$work" "$prefix"
cd "$work"

fetch() {
    local url=$1 sha=$2 out=$3
    curl -fsSL --retry 5 --retry-delay 10 -o "$out" "$url"
    echo "$sha  $out" | sha256sum -c -
}

fetch "$NETTLE_URL" "$NETTLE_SHA256" nettle.tar.gz
fetch "$LEANCRYPTO_URL" "$LEANCRYPTO_SHA256" leancrypto.tar.gz
fetch "$GNUTLS_URL" "$GNUTLS_SHA256" gnutls.tar.xz
tar xf nettle.tar.gz
tar xf leancrypto.tar.gz
tar xf gnutls.tar.xz

(cd "nettle-$NETTLE_VERSION" &&
 ./configure --prefix="$prefix" --libdir="$prefix/lib" \
     --disable-documentation --disable-openssl --disable-static &&
 make -j"$jobs" && make install)

(cd "leancrypto-$LEANCRYPTO_VERSION" &&
 meson setup build --prefix="$prefix" --libdir=lib \
     --buildtype=release -Dapps=disabled -Dtests=disabled &&
 meson compile -C build -j "$jobs" && meson install -C build)

export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"
export LDFLAGS="${LDFLAGS:-} -Wl,-rpath,$prefix/lib"
(cd "gnutls-$GNUTLS_VERSION" &&
 ./configure --prefix="$prefix" --libdir="$prefix/lib" \
     --with-leancrypto --without-p11-kit --without-tpm --without-tpm2 \
     --without-brotli --disable-doc --disable-tests --disable-guile \
     --without-idn --with-included-unistring --disable-static --disable-cxx &&
 make -j"$jobs" && make install)

"$prefix/bin/gnutls-cli" --version | head -1
"$prefix/bin/gnutls-cli" --list | grep MLKEM
