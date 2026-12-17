set -euo pipefail
q=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
rustc -Vv
cargo -V
python3 -c 'import capstone;print(capstone.__version__)'
sha256sum src/evm/{src/{fork_state,precompiles,system}.rs,Cargo.lock}
python3 "$q/../dispatcher-placement/check.py" >"$t/map"
diff -u "$q/../dispatcher-placement/offline.log" "$t/map"
head -6 "$t/map"
grep -E '^08(00|13)' "$t/map"
readelf -wf artifacts/node/115/hl-node |grep -E "pc=0+(38984a0|38988b0|38bebf0|38e1060|38e41f0)"
python3 "$q/trace.py" "$t/schema"
for mode in debug release; do
 echo "$mode"
 flags=()
 if [[ $mode == release ]]; then flags=(--release); fi
 args=(--locked --offline --manifest-path src/evm/Cargo.toml "${flags[@]}")
 cargo build -q "${args[@]}"
 pair="$q/check.rs:schema"
 rustc --edition=2021 "${pair%:*}" -L dependency=src/evm/target/$mode/deps --extern evm=src/evm/target/$mode/libevm.rlib -o "$t/check"
 "$t/check" "$t/${pair#*:}"
 cargo test -q "${args[@]}"|sed -n '/test result:/s/; finished in .*//p'
done
