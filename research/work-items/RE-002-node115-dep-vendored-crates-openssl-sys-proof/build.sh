#!/bin/bash
set -eu
mkdir -p work
tmp=$(mktemp -d work/openssl-sys.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cache=${1:-$HOME/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f}
unpack() {
    archive="$cache/$1.crate"
    echo "$2  $archive" | sha256sum --check --status
    tar -xzf "$archive" -C "$tmp"
}
unpack libc-0.2.191 65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a
unpack openssl-sys-0.9.109 90096e2e47630d78b7d1c20952dc621f957103f8bc2c8359ec81290d75238571
rustc +1.95.0 -V
rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name libc "$tmp/libc-0.2.191/src/lib.rs" -o "$tmp/liblibc.rlib" --cap-lints allow
cfg=(--cfg openssl)
for version in 101 102 102f 102h 110 110f 110g 110h 111 111b 111c 111d 300; do
    cfg+=(--cfg "ossl$version")
done
rustc +1.95.0 --edition=2021 --crate-type=lib --crate-name openssl_sys --extern libc="$tmp/liblibc.rlib" \
    "${cfg[@]}" --cap-lints allow -O -Ccodegen-units=1 --emit=obj "$tmp/openssl-sys-0.9.109/src/lib.rs" -o "$tmp/sys.o"
python3 "$(dirname "$0")/verify.py" "$tmp/sys.o"
