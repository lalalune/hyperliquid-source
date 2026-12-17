set -euo pipefail
q=$(dirname "$0")
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
python3 -c 'import capstone,sys;print(sys.version,capstone.__version__)'
objdump --version | head -1
readelf -wf "$n"|grep -E 'pc=0+(38e1060|38e41f0|38bebf0|46de430|46ef710)\.'
readelf -rW "$n"|grep -E '^0+(646e4f8|646e518|64e28a0|64df620) '
objdump -s --start-address=0x646e4e0 --stop-address=0x646e520 "$n"
objdump -s --start-address=0x4481ef --stop-address=0x44820a "$n" | sed "s/[[:space:]]*$//"
for r in 38e137f:38e13cd 38e44b8:38e4505 38bebf0:38bee7b 46de430:46de535 46ef710:46ef750 46f289a:46f28d4; do
 objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
 sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
bash "$q/check.sh"
bash "$q/../perp-price-rows/check.sh"
# Replay prior tree/dispatch controls with only the external list reduced.
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
old="$q/../read-context-dispatch"
sed -e "s|../../../../src/evm|$PWD/src/evm|" -e 's/if \*key != spot/if !keys[..2].contains(key) \&\& !keys[7..9].contains(key) \&\& *key != spot/' -e 's/external=19/external=15/' "$old/oracle.rs" >"$t/oracle.rs"
cp "$old/check.sh" "$t/"
bash "$t/check.sh"
for flag in '' --release; do
 cargo test -q --locked --offline --manifest-path src/evm/Cargo.toml $flag | sed -n '/test result:/s/; finished in .*//p'
done
