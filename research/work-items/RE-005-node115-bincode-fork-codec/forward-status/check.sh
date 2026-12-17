set -euo pipefail
p=$(dirname "$0")
s=src/bincode-fork
n=artifacts/node/115/hl-node
fixtures=research/work-items/RE-008-node115-consensus-signing/fixtures.tsv
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version|head -1
sha256sum "$n" $s/{Cargo.lock,src/{lib,forward,de,enc}.rs,tests/forward_status.rs} "$fixtures" "$p/diff.rs"
python3 -B research/work-items/RE-017-node115-replay-forward-typed-variants/verify.py
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 581f160 5b561e0 4e05ad0 59cdf40 4e057e0 51ff790 542d2c0 5826dc0 5827e70; do
 line=$(grep -E "pc=0+$va\.\." "$t/fdes")
 echo "$line"
 end=${line##*..}
 objdump -wd -Mintel --start-address=0x$va --stop-address=0x$end "$n" | sed 's/ <.*//;s/ *$//'
done
objdump -s --start-address=0x935b40 --stop-address=0x935b5c "$n"|sed 's/ *$//'

cargo build --quiet --lib --offline --locked --target-dir "$t" --manifest-path "$s/Cargo.toml"
args=(--edition 2024 -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib")
rustc "${args[@]}" -O "$p/diff.rs" -o "$t/diff"
"$t/diff" "$fixtures"
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4;print} END{print "passed",n}'
done
sed 's/v.extend(\[4; 20\])/v.extend([4; 19])/' "$s/tests/forward_status.rs" >"$t/control.rs"
rustc "${args[@]}" --test "$t/control.rs" -o "$t/control"
if "$t/control" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'panicked at' "$t/error" | sed "s|$t|TEMP|g"
