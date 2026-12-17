set -euo pipefail
q=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
sha256sum src/evm/{src/precompiles.rs,tests/spot_dense.rs,Cargo.lock}
dd if=artifacts/node/115/hl-node of="$t/table" bs=1 skip=$((0x646e4e0-8192)) count=672 status=none
sha256sum <"$t/table"
for mode in debug release; do
    echo "$mode"
    flag=()
    if [[ $mode == release ]]; then flag=(--release); fi
    cargo build -q --locked --offline --manifest-path src/evm/Cargo.toml "${flag[@]}"
    rustc --edition=2021 "$q/oracle.rs" -L dependency="src/evm/target/$mode/deps" --extern evm="src/evm/target/$mode/libevm.rlib" -o "$t/test"
    "$t/test" "$t/table"
done
