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
sha256sum "$n" $s/{Cargo.lock,src/{de,lib,calendar}.rs,tests/block_calendar.rs} src/node115-daycount-date/src/lib.rs "$p/dates.rs"
readelf -wf "$n" | grep -E ' FDE .*pc=0+(59d5ea0|4ece880|1628f50)\.'
readelf -Wr "$n" | grep -E '^0+64dfff0 '
readelf -WS "$n" | grep ' \.rodata '
for range in 59d5ea0:59d5f85 4ece880:4eceac3 1628f50:16290ca; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$n" | sed 's/ <.*//;s/ *$//'
done
xxd -s0x46bcaa -l801 "$n" | sed 's/ *$//'
rustc --edition 2024 -O --crate-type rlib --crate-name reference src/node115-daycount-date/src/lib.rs -o "$t/libreference.rlib"
rustc --edition 2024 -O "$p/dates.rs" --extern reference="$t/libreference.rlib" -o "$t/dates"
"$t/dates"
sed 's/offset + 5/offset + 6/' "$s/src/calendar.rs" >"$t/calendar.rs"
sed 's|../../../../src/bincode-fork/src/calendar.rs|calendar.rs|' "$p/dates.rs" >"$t/control.rs"
rustc --edition 2024 -O "$t/control.rs" --extern reference="$t/libreference.rlib" -o "$t/control"
if "$t/control" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$t/error"
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4;print} END{print "passed",n}'
done
