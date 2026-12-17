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
readelf -wf "$n" | grep -E 'pc=0+(3c11570|3c4a9b0|3c059f0|46deb90|469f430|3dd6950|452aec0)\.'
readelf -rW "$n" | grep -E '064e(4ee8|9620|9600|9558|4e90) '
for r in 38e3870:38e3880 3c11570:3c118d7 3c4a9b0:3c4ac15 469f430:469f80f 3c059f0:3c05be3 46deb90:46decad 3dd6950:3dd6f59 452aec0:452b014; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
python3 -c "import capstone; print(capstone.__version__)"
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
done
