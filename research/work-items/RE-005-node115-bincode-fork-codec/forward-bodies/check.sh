set -euo pipefail
p=$(dirname "$0")
s=src/bincode-fork
n=artifacts/node/115/hl-node
old=src/node115-replay-forward-frame
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version|head -1
sha256sum "$n" $s/{Cargo.lock,src/{lib,forward,de,enc}.rs,tests/forward.rs} "$old/src/lib.rs" "$p/diff.rs"
python3 -B research/work-items/RE-017-node115-replay-forward-typed-variants/verify.py
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 581f160 5966b90 59676c0 5b5b360 58221e0 5822260 5821f30 51ffde0 58263c0; do
 line=$(grep -E "pc=0+$va\.\." "$t/fdes")
 echo "$line"
 end=${line##*..}
 objdump -wd -Mintel --start-address=0x$va --stop-address=0x$end "$n" | sed 's/ <.*//;s/ *$//'
done
objdump -s --start-address=0x935b40 --stop-address=0x935b5c "$n"|sed 's/ *$//'
for crate in "$s" "$old"; do
 cargo build --quiet --lib --offline --locked --target-dir "$t" --manifest-path "$crate/Cargo.toml"
done
args=(--edition 2024 -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib")
rustc "${args[@]}" -O "$p/diff.rs" --extern old="$t/debug/libnode115_replay_forward_frame.rlib" -o "$t/diff"
"$t/diff"
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4;print} END{print "passed",n}'
done
sed 's/v.extend(\[13; 32\])/v.extend([13; 31])/' "$s/tests/forward.rs" >"$t/control.rs"
rustc "${args[@]}" --test "$t/control.rs" -o "$t/control"
if "$t/control" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'panicked at' "$t/error" | sed "s|$t|TEMP|g"
