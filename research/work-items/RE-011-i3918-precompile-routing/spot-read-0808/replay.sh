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
grep '^0808 ' "$t/map"
readelf -wf "$n" | grep -E 'pc=0+(38e35f0|46aac00|46aa570|3c087b0|3c11570|46de430|46ef710|46dd620)\.'
readelf -rW "$n" | grep -E '064e(4e90|5b38|5a60|28a0) '
for r in 38e35f0:38e3b36 46aac00:46aacdb 46aacf7:46aad01 46aa570:46aa753 3c087b0:3c08902 3c11570:3c115a2 46de430:46de457 46de4ca:46de53d 46de5a7:46de5c2 46ef710:46ef727 46f2c8e:46f2cc8 46f12f1:46f130e 46dd620:46dd719; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
python3 -c "import capstone; print(capstone.__version__)"
python3 "$p/vectors.py" "$t/schema"
sha256sum <"$t/schema"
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
