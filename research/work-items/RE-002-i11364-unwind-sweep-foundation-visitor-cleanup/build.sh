#!/usr/bin/env bash
# Save ThinLTO objects. Do not link or run the probes.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
here=$(realpath "$(dirname "$0")")
mkdir -p work
out=$(mktemp -d "${1:-$PWD/work}/visitors.XXXXXXXX")
echo "$out"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0
unset CARGO_PROFILE_RELEASE_CODEGEN_UNITS
for model in target hinted evm evm4; do
    args=()
    case "$model" in
        target|hinted)
            package=alt_state_decode_bin
            src=l1map-hinted-rows
            args=(--target x86_64-unknown-linux-gnu)
            if [[ "$model" == target ]]; then
                src=l1map-rmp-visitors-validator-state
                export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
            fi ;;
        evm|evm4)
            package=alt_evm_decode_bin
            src=l1map-rmp-visitors-evm
            if [[ "$model" == evm4 ]]; then
                export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
            fi ;;
    esac
    export CARGO_TARGET_DIR="$out/$model"
    (cd "$here/../RE-001-node115-$src/harness"
     cargo +1.95.0 rustc --locked --offline -j4 --release "${args[@]}" -p "$package" -- -Clinker=true)
    unset CARGO_PROFILE_RELEASE_CODEGEN_UNITS
done
python3 -B "$here/replay.py" --objects "$out"
