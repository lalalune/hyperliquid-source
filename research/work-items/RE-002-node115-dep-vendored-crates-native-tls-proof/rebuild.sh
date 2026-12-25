#!/bin/bash
set -eu
p=$(dirname "$0")
base="$p/../RE-002-node115-openssl-connector-link/probe"
d=work/tls/build
mkdir -p "$d/src"
for file in Cargo.toml Cargo.lock; do
    sed -e 's/0\.2\.14/0.2.12/g' \
        -e 's/87de3442987e9dbec73158d5c715e7ad9072fda936bb03d19d7fa10e00520f0e/a8614eb2c83d59d1c8cc974dd3f920198647674a0a035e1af1fa58707e317466/' \
        "$base/$file" > "$d/$file"
done
cp "$p/probe.rs" "$d/src/main.rs"
cd "$d"
sha256sum -c <<'HASH'
995c3f46047d22b9f9a11c3c7cf7eee05a904e70036ee3ce0013f502417e3b05  Cargo.lock
02432eb1812c3e24457a99eda5f7dc45ddc2e1ffe8a294fa8667b045be463808  Cargo.toml
HASH
if [ "${1:-}" = --fetch ]; then
    cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu
fi
cargo +1.95.0 build --locked --release --offline -j2
