set -euo pipefail
s=src/bincode-fork
n=artifacts/node/115/hl-node
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$n" $s/{Cargo.lock,src/{de,enc}.rs,tests/client_success_writers.rs}
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 5aaa810 5aaac40 4fb65f0 4fb64c0 58292c0 4e055d0 5829210 5967060 5967290 4ecaba0 4ecacb0 58221e0 58223a0 5822260 5822370 5b56e10 5b56f70; do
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
sed 's/| (1 << 4) |/| (2 << 4) |/' "$s/tests/client_success_writers.rs" >"$t/control.rs"
rustc --edition 2024 --test "$t/control.rs" -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib" -o "$t/run"
if "$t/run" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$t/error"
p=$(dirname "$0")
sha256sum "$p/diff.rs" src/node115-{client-block-success,daycount-date,varint-buffer-writer}/src/lib.rs src/node115-client-block-success/Cargo.lock
cargo build --quiet --lib --offline --locked --target-dir "$t" --manifest-path src/node115-client-block-success/Cargo.toml
rustc --edition 2024 -O "$p/diff.rs" -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib" --extern client="$t/debug/libnode115_client_block_success.rlib" -o "$t/diff"
"$t/diff"
