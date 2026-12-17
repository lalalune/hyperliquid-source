set -euo pipefail
q=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
sha256sum src/evm/{src/{precompiles,system}.rs,Cargo.lock}
python3 "$q/vectors.py" "$t/cases"
sha256sum <"$t/cases"
for mode in debug release; do
 echo "$mode"
 flags=()
 if [[ $mode == release ]]; then flags=(--release); fi
 cargo build -q --locked --offline --manifest-path src/evm/Cargo.toml "${flags[@]}"
 rustc --edition=2021 "$q/probe.rs" -L dependency=src/evm/target/$mode/deps --extern evm=src/evm/target/$mode/libevm.rlib -o "$t/probe"
 "$t/probe" "$t/cases"
done
