#!/bin/bash
set -eu
p=$(dirname "$0")
for v in 1.0.3 1.1.0; do
    d=work/idna-$v-probe
    mkdir -p "$d/src"
    cp "$p/src/main.rs" "$d/src/"
    sed "s/=1\.0\.3/=$v/" "$p/Cargo.toml" >"$d/Cargo.toml"
    cp "$p/Cargo.lock" "$d/"
    if [[ $v = 1.1.0 ]]; then
        sed -i '/^name = "idna"$/,+3 {s/1\.0\.3/1.1.0/;s/686f825264d630750a544639377bae737628043f20d38bbc029e8f29ea968a7e/3b0875f23caa03898994f6ddc501886a45c7d3d62d04d2d90788d47be1b1e4de/;}' "$d/Cargo.lock"
    fi
    cargo +1.95.0 build --release --locked -j2 --target x86_64-unknown-linux-gnu --target-dir work/idna-build --manifest-path "$d/Cargo.toml" "$@"
    cp work/idna-build/x86_64-unknown-linux-gnu/release/idna-proof "$d/reference"
done
