#!/bin/sh
set -eu
p="$(cd "$(dirname "$0")" && pwd)"
base="$p/../RE-002-node115-tokio-runtime-link/probe"
: "${CARGO_TARGET_DIR:?choose the target of the Tokio runtime probe}"
d="$(mktemp -d)"
trap 'rm -rf "$d"' EXIT
export RUSTFLAGS=-Csave-temps
for units in 4 8 12
do
    dst="$d/timeguard$units"
    mkdir -p "$dst/src"
    cp "$p/main.rs" "$dst/src/main.rs"
    sed "s/parkprobe/timeguard$units/" "$base/Cargo.toml" > "$dst/Cargo.toml"
    sed "s/parkprobe/timeguard$units/" "$base/Cargo.lock" > "$dst/Cargo.lock"
    printf '\n[profile.release.package.tokio]\ncodegen-units=%d\n' "$units" >> "$dst/Cargo.toml"
    if [ "$units" = 4 ]
    then
        lock=64bde9a985e5fcb070acedbd3c76227a0865188f7217778f07eb684f343a27d0
        manifest=ccf285c8f619b9118e6bcb6e02b5d1551d6a253110175a6a71042e1e24947d81
    elif [ "$units" = 8 ]
    then
        lock=c2f0609bff6a742b21ea01d6af1a750aa4333bf243c54b7d3cc8868edeea4cf0
        manifest=d93ace0a9044fbc309879ec63426ebb7d512b77bb3fe55e8fd8e0ee474885cb1
    else
        lock=e635196495deebf4d0b13278a66b2c22f60bfaecc3f6f10aa83847309b9cc9ce
        manifest=5f91678fa1f851140f31b65c1c1f0aa90f63f0a4efc0ef76eabbd352d66dcbfd
    fi
    (cd "$dst" && printf '%s  Cargo.lock\n%s  Cargo.toml\n' "$lock" "$manifest" | sha256sum -c -)
    cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$dst/Cargo.toml"
done
