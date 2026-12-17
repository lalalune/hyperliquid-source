set -euo pipefail
d=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
b=artifacts/node/115/hl-node
echo "RE-011 #115 bash $d/replay.sh"
python3 "$d/../dispatcher-placement/check.py" > "$t/check"
diff -u "$d/../dispatcher-placement/offline.log" "$t/check"
head -4 "$t/check"
grep '^0809 ' "$t/check"
dd if="$b" of="$t/table" bs=1 skip=$((0x646e4e0-8192)) count=672 status=none
for bounds in 38be23c:38be246 38be438:38be482 38e3b4e:38e3b85 38e3bd0:38e3bef 38e3c34:38e3c40 38e3c8e:38e3c92; do
    objdump -d -Mintel --start-address=0x${bounds%:*} --stop-address=0x${bounds#*:} "$b" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
cargo --version
args=(--locked --offline --manifest-path src/evm/Cargo.toml --target-dir "$t")
for mode in debug release; do
    flag=()
    if [[ $mode == release ]]; then flag=(--release); fi
    echo "$mode"
    cargo build -q "${args[@]}" "${flag[@]}"
    cargo test -q "${args[@]}" "${flag[@]}" | sed -n '/test result:/s/; finished in .*//p'
    rustc --edition=2021 "$d/oracle.rs" -L dependency="$t/$mode/deps" --extern evm="$t/$mode/libevm.rlib" -o "$t/oracle"
    "$t/oracle" "$t/table"
done
