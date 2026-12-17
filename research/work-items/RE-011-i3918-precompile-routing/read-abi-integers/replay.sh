set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "RE-011 #115 bash $p/replay.sh"
python3 "$p/../dispatcher-placement/check.py" >"$t/map"
diff -u "$p/../dispatcher-placement/offline.log" "$t/map"
head -6 "$t/map"
objdump --version |head -1
readelf -wf "$n" | grep -E 'pc=0+(3897b10|3897c00|3898f30|3896ec0|3897020|3897200)\.'
for r in 3896ec0:389701c 3897020:38971f5 3897200:389733e 3897b10:3897bb8 3897c00:3897cba 3898f30:3898fd8; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
python3 -c "import capstone; print(capstone.__version__)"
python3 "$p/calls.py" "$t/map" | tee "$t/schema"
cargo --version
args=(--locked --offline --manifest-path src/evm/Cargo.toml --target-dir "$t")
for mode in debug release; do
    flag=()
    if [[ $mode == release ]]; then flag=(--release); fi
    echo "$mode"
    cargo build -q "${args[@]}" "${flag[@]}"
    cargo test -q "${args[@]}" "${flag[@]}" | sed -n '/test result:/s/; finished in .*//p'
    rustc --edition=2021 "$p/oracle.rs" -L dependency="$t/$mode/deps" --extern evm="$t/$mode/libevm.rlib" -o "$t/oracle"
    "$t/oracle" "$t/schema"
done
