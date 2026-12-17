set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "RE-011 #115 bash $p/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c
sha256sum "$n"
python3 --version
rustc --version
readelf --version | head -1
objdump --version | head -1
readelf -wf "$n" | grep -E 'pc=0+(38e35f0|3c11570|38d2790|46df360|452aec0|3dc44c0)\.'
readelf -rW "$n" | grep -E '064e(4e90|9558) '
for r in 38e387a:38e3880 3c1183a:3c1187a 38d2790:38d2878 46df360:46df5b8 452aec0:452b014 3dc44c0:3dc466f; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
python3 "$p/vectors.py" > "$t/schema"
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
    "$t/oracle" <"$t/schema"
    if sed '1s/ 0$/ 1/' "$t/schema" | "$t/oracle" >"$t/bad" 2>&1; then exit 1; fi
    grep 'assertion .* failed: 0 0 0 1' "$t/bad"
done
