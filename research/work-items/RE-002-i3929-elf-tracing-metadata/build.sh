#!/usr/bin/env bash
# From repository root. The only online operation is optional locked fetch.
set -eu
export CARGO_PROFILE_RELEASE_LTO=off
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
for harness in h2-tracing-log hyper-fork-tracing-log alloy-trie jsonrpsee-itoa; do
    manifest=research/work-items/RE-002-i3929-$harness-census/harness/Cargo.toml
    if [[ $1 == fetch ]]; then
        cargo +1.95.0 fetch --locked --manifest-path "$manifest"
        continue
    fi
    out="$PWD/work/$1/${harness%-tracing-log}"
    build_object() {
        local dirs=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$1-$2")
        [[ ${#dirs[@]} == 1 && -d ${dirs[0]} ]]
        cargo +1.95.0 rustc --offline --locked --release -j4 --manifest-path "$manifest" \
            --target-dir "$out" -p "$1" --lib -- --remap-path-prefix="${dirs[0]}=$3" \
            -Ccodegen-units=1 --emit=obj
    }
    case "$harness" in
        h2-tracing-log)
            build_object h2 0.3.26 "$vendor/h2"
            build_object hyper 0.14.29 "$vendor/hyper" ;;
        hyper-fork-tracing-log) build_object hyper 0.14.16 z_forks/hyper-fork ;;
        alloy-trie) build_object alloy-trie 0.9.5 "$vendor/alloy-trie" ;;
        jsonrpsee-itoa) build_object jsonrpsee-core 0.26.1 "$vendor/jsonrpsee-core" ;;
    esac
done
