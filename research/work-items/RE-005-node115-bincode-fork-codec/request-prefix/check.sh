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
sha256sum "$b" $s/{Cargo.lock,src/de.rs,tests/request_prefix.rs} src/node115-{gossip-rpc-request,u64-reader-state}/lib.rs
readelf -wf "$b" | grep -E ' FDE .*pc=0+(5aac6a0|4e4a1e0|5821150|5821250)'
for pair in 5aac6a0:5aac7b7 4e4a284:4e4a330; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
for addr in 0x4519b0 0x456bb0; do objdump -s --start-address=$addr --stop-address=$((addr+16)) "$b"; done
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | grep 'test result:'
done
for c in bincode-fork node115-gossip-rpc-request; do
 cargo build --lib --quiet --offline --locked --target-dir "$t/$c" --manifest-path src/$c/Cargo.toml
done
a=$t/bincode-fork/debug
r=$t/node115-gossip-rpc-request/debug
compare() {
 rustc --edition 2024 "$1" -L dependency="$a/deps" -L dependency="$r/deps" --extern bincode_fork="$a/libbincode_fork.rlib" --extern node115_gossip_rpc_request="$r/libnode115_gossip_rpc_request.rlib" -o "$t/run"
}
compare "$p/diff.rs"
"$t/run"
sed 's/o.charged/o.charged + 1/' "$p/diff.rs" >"$t/control.rs"
compare "$t/control.rs"
if "$t/run" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$t/error"
