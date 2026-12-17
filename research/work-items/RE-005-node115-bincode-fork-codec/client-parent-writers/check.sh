set -euo pipefail
s=src/bincode-fork
n=artifacts/node/115/hl-node
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$n" $s/{Cargo.lock,src/{de,enc}.rs,tests/parent_writers.rs}
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 5967060 5967290 59681d0 5967f70 5966a30 59668d0 58265d0 58275b0 4de66a0 4de6670 58263c0 58267a0 51ffaa0 51ffde0 5201150 5200810 542c7d0 4e05700 4e05550 5822370 58223a0; do
 line=$(grep -E "pc=0+$va\\.\\." "$t/fdes")
 echo "$line"
 end=${line##*..}
 objdump -wd -Mintel --start-address=0x$va --stop-address=0x$end "$n" | sed 's/ <.*//;s/ *$//' >"$t/body"
 cat "$t/body"
done
for addr in 0x459e6c 0x45a05c; do objdump -s --start-address=$addr --stop-address=$((addr+4)) "$n" | sed 's/ *$//'; done
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4;print} END{print "passed",n}'
done
cargo build --lib --quiet --offline --locked --target-dir "$t" --manifest-path "$s/Cargo.toml"
sed 's/data.push(recovery);/data.push(recovery ^ 1);/' "$s/tests/parent_writers.rs" >"$t/control.rs"
rustc --edition 2024 --test "$t/control.rs" -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib" -o "$t/run"
if "$t/run" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$t/error" | cut -c1-180
