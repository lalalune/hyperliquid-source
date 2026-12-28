#!/usr/bin/env bash
# RE-001 #3914. Preserve the actual ThinLTO objects passed to the linker.
set -euo pipefail
d=$(realpath "$1")
cd "$(dirname "$0")/../../.."
export CARGO_HOME="$d/cargo" CARGO_INCREMENTAL=0
for name in search lookup3 prune prune7; do
    args=()
    case $name in
        search)
            path=research/work-items/RE-001-i3914-vote-quorums/harness
            args=(-Csymbol-mangling-version=v0 -Cllvm-args=-import-instr-limit=70) ;;
        lookup3)
            path=research/work-items/RE-010-node115-l1-shared-quorum-and-get-twins/probe
            args=(-Ccodegen-units=3) ;;
        prune|prune7)
            path=research/work-items/RE-009-node115-agy-abci-b1/crate
            args=(-Cllvm-args=-import-instr-limit=70)
            if [[ $name == prune7 ]]; then args+=(-Ccodegen-units=7); fi ;;
    esac
    export KEEP="$d/$name.objects" CARGO_TARGET_DIR="$d/$name"
    mkdir "$KEEP"
    export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh ${args[*]} --cap-lints=allow"
    cargo +1.95.0 build --manifest-path "$path/Cargo.toml" --locked --offline --release
done
