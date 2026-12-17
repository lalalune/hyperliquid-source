set -euo pipefail
q=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
python3 "$q/../spot-reverse-probe/vectors.py" >"$t/cases"
sha256sum <"$t/cases"
for mode in debug release; do
    echo "$mode"
    flag=()
    if [[ $mode == release ]]; then flag=(--release); fi
    cargo build -q --locked --offline --manifest-path src/evm/Cargo.toml "${flag[@]}"
    rustc --edition=2021 "$q/oracle.rs" -L dependency="src/evm/target/$mode/deps" --extern evm="src/evm/target/$mode/libevm.rlib" -o "$t/test"
    "$t/test" <"$t/cases"
done
