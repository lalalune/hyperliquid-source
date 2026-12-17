set -euo pipefail
p=$(dirname "$0")
s=src/bincode-fork
n=artifacts/node/115/hl-node
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$n" $s/{Cargo.lock,src/{de,enc}.rs,tests/replay_envelope.rs} src/node115-{client-block-success,replay-wire-encoder}/src/lib.rs src/node115-replay-wire-encoder/Cargo.lock "$p/diff.rs"
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 4e49490 4eff5f0 4e052f0 4fb5ce0; do
 line=$(grep -E "pc=0+$va\.\." "$t/fdes")
 echo "$line"
 end=${line##*..}
 objdump -wd -Mintel --start-address=0x$va --stop-address=0x$end "$n" | sed 's/ <.*//;s/ *$//' >"$t/body"
 if test "$va" = 4e49490; then grep 'call.*4eff5f0' "$t/body"; else cat "$t/body"; fi
done
for addr in 0x919611 0x9174b5 0x451270 0x459e6c 0x45a05c; do objdump -s --start-address=$addr --stop-address=$((addr+144)) "$n" | sed 's/ *$//'; done
for crate in "$s" src/node115-replay-wire-encoder; do
 cargo build --quiet --lib --offline --locked --target-dir "$t" --manifest-path "$crate/Cargo.toml"
done
rustc --edition 2024 -O "$p/diff.rs" -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib" --extern client=$(echo "$t"/debug/deps/libnode115_client_block_success-*.rlib) --extern writer="$t/debug/libnode115_replay_wire_encoder.rlib" -o "$t/diff"
"$t/diff"
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4;print} END{print "passed",n}'
done
sed 's/vec!\[0; 73\]/vec![0; 72]/' "$s/tests/replay_envelope.rs" >"$t/control.rs"
rustc --edition 2024 --test "$t/control.rs" -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib" -o "$t/control"
if "$t/control" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'panicked at' "$t/error" | sed "s|$t|TEMP|g"
