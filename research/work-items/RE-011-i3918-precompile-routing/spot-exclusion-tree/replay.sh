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
readelf -wf "$n" | grep -E 'pc=0+(3c11570)\.'
readelf -rW "$n" | grep -E '064e4e90 '
for r in 38e3870:38e3880 3c11570:3c1161d 3c1184d:3c1187a; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
cargo --version
args=(--locked --offline --manifest-path src/evm/Cargo.toml --target-dir "$t")
for mode in debug release; do
    flag=()
    if [[ $mode == release ]]; then flag=(--release); fi
    echo "$mode"
    cargo build -q "${args[@]}" "${flag[@]}"
    cargo test -q "${args[@]}" "${flag[@]}" --test spot_snapshot -- --test-threads=1 --format pretty | sed "s@; finished in .*@@" | sed '${/^$/d;}'
done
