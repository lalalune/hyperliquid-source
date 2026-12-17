set -euo pipefail
q=$(dirname "$0")
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version|head -1
sha256sum src/evm/{Cargo.lock,src/precompiles.rs,tests/position_snapshot.rs}
readelf -wf "$n"|grep -E 'pc=0+(38e1060|38e41f0|38bebf0|4716be0|42051d0)\.'
readelf -rW "$n"|grep -E '^0+(646e4f8|646e518|64e7b48) '
for r in 38e133b:38e15de 38e447d:38e46df 38bec7f:38becd5 38bedde:38bee0c 4716be0:4716cb6 42051d0:420536a; do
 objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
 sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
for flag in '' --release; do
 echo "cargo test --locked --offline --manifest-path src/evm/Cargo.toml $flag" | sed 's/ *$//'
 cargo test --locked --offline --manifest-path src/evm/Cargo.toml $flag |sed -nE '/^test (tree_|ring_|result:)/s/; finished in .*//p'
done
bash "$q/../position-market-admission/check.sh"
