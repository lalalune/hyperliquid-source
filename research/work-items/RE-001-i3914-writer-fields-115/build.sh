#!/usr/bin/env bash
# RE-001 #3914. Use fresh targets and keep the objects before linking.
set -euo pipefail
d=$(realpath "$1")
packet=$(dirname "$(realpath "$0")")
cd "$packet/../../.."
for version in baseline current; do
    for wave in 2 3 4; do
        name=wave$wave
        src=research/work-items/RE-001-node115-first-party-serialize-$name-census/harness
        dir="$d/$version"
        p="$dir/probe-$name"
        mkdir -p "$dir"
        mkdir "$p" "$dir/$name.objects"
        cp -r "$src"/{Cargo.toml,Cargo.lock,src} "$p/"
        if [[ "$version" == current ]]; then
            sed -i 's/=1\.0\.140/=1.0.152/' "$p/Cargo.toml"
            cargo +1.95.0 update --offline --manifest-path "$p/Cargo.toml" -p serde_json --precise 1.0.152
            (cd "$dir" && sha256sum -c "$packet/wave$wave.sha256")
        fi
        export KEEP="$dir/$name.objects" CARGO_TARGET_DIR="$dir/$name" CARGO_INCREMENTAL=0
        flags=("-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh"
               --cap-lints allow "--remap-path-prefix=$HOME=~")
        for lib in serde_core rmp-serde serde_json; do
            ver=$(awk -v name="$lib" '$1=="name" && $3=="\""name"\"" {getline;gsub(/"/,"",$3);print $3}' "$p/Cargo.lock")
            home=$(realpath "${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*/"$lib-$ver")
            flags+=("--remap-path-prefix=$home=/home/ubuntu/hl/code_Mainnet/z_vendor/$lib")
        done
        printf -v CARGO_ENCODED_RUSTFLAGS '%s\037' "${flags[@]}"
        export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS%?}"
        cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
            build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
    done
done
