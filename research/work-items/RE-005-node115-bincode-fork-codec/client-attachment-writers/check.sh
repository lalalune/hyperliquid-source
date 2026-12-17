set -euo pipefail
p=$(dirname "$0")
s=src/bincode-fork
b=artifacts/node/115/hl-node
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" src/node115-attachment-reader/lib.rs $s/{Cargo.lock,src/{de,enc}.rs,tests/attachment_writers.rs} src/node115-varint-{buffer-writer/src,size-state}/lib.rs
readelf -wf "$b" | grep -E ' FDE .*pc=0+(5aaa810|5aaac40|4fb65f0|4fb64c0|5b56e10|5b56f70|5822260|5822370|58220e0|5821f30|5822910|5822b90)'
readelf -rW "$b" | grep -E '^0+(64df520|64df508) '
for pair in 5aaa810:5aaab63 5aaac40:5aaaf54 4fb65f0:4fb672d 4fb64c0:4fb65e1 5b56e10:5b56f70 5b56f70:5b5708a 5822260:58222d8 5822370:582239b 58220e0:5822157 5821f30:58220d6 5822910:5822b90 5822b90:5822c44; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
for addr in 0x459e6c; do objdump -s --start-address=$addr --stop-address=$((addr+4)) "$b" | sed 's/ *$//'; done
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | grep 'test result:'
done
cargo build --lib --quiet --offline --locked --target-dir "$t" --manifest-path "$s/Cargo.toml"
rustc --edition 2024 --crate-name sizes --crate-type lib src/node115-varint-size-state/lib.rs -o "$t/libsizes.rlib"
compare() {
 rustc --edition 2024 -O "$1" -L dependency="$t/debug/deps" --extern bincode_fork="$t/debug/libbincode_fork.rlib" --extern sizes="$t/libsizes.rlib" -o "$t/run"
}
compare "$p/diff.rs"
"$t/run"
sed 's/checked_add(32)/checked_add(31)/' "$p/diff.rs" >"$t/control.rs"
compare "$t/control.rs"
if "$t/run" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$t/error"
