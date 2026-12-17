set -euo pipefail
p=$(dirname "$0")
s=src/bincode-fork
t=work/serkvs
mkdir -p "$t"
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$n" "$s"/{Cargo.lock,src/{de,enc}.rs,tests/kvs_rows.rs}
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 232c140 2cd7660 232bd60 2cd7ac0 58225c0 5822700 2cd7fb0 2935e30; do
 line=$(grep -E "pc=0+$va\.\." "$t/fdes")
 echo "$line"
 end=${line##*..}
 objdump -wd -Mintel --start-address=0x$va --stop-address=0x$end "$n" | sed 's/ <.*//;s/ *$//'
done
readelf -rW "$n" | grep -E '00000000064e6c(38|40) '
objdump -s --start-address=0x60be8c --stop-address=0x60be9c "$n" | sed 's/ *$//'
for mode in dev release; do
 echo "$mode"
 cargo test --offline --locked -q --manifest-path "$s/Cargo.toml" --profile "$mode" --test kvs_rows
 cargo test --offline --locked -q --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4} END{print "passed",n}'
done
