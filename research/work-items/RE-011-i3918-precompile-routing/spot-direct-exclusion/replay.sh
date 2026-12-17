set -euo pipefail
q=$(dirname "$0")
echo "RE-011 #115 bash $q/replay.sh"
bash "$q/../spot-admission-order/replay.sh"
n=artifacts/node/115/hl-node
readelf -wf "$n" | grep 'pc=00000000038d2790'
for r in 3c11581:3c11639 3c1184d:3c11868; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
sha256sum src/evm/{Cargo.lock,src/precompiles.rs,tests/spot_dense.rs} "$q/../spot-book-median/vectors.py"
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
python3 "$q/../spot-book-median/vectors.py" >"$t/local"
sha256sum <"$t/local"
for mode in debug release; do
    flag=()
    if [[ $mode == release ]]; then flag=(--release); fi
    echo "$mode"
    cargo build -q --locked --offline --manifest-path src/evm/Cargo.toml --target-dir "$t" "${flag[@]}"
    rustc --edition=2021 "$q/oracle.rs" -L dependency="$t/$mode/deps" --extern evm="$t/$mode/libevm.rlib" -o "$t/oracle"
    "$t/oracle" <"$t/local"
done
