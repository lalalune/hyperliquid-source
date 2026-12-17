set -euo pipefail
p=$(dirname "$0")
s=src/bincode-fork
n=artifacts/node/115/hl-node
t=work/serabc
mkdir -p "$t"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$n" "$s"/{Cargo.lock,src/{abci,de,enc}.rs,tests/abci_hash.rs} src/net-utils/{Cargo.lock,src/stream_protocols.rs} src/node115-greeting-encoder/tests/schema.tsv "$p/diff.rs"
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 2ceaf00 2ce1dc0 2cd9710 2cd7bb0 2cd7ac0 232cfe0 2e3c0f0 2cd7d90 27392f0 232c5f0 24e80f0 2dd25f0 232be90 2455370 2cd7d20 2cd7830 2941350 2cd7ca0 2cd6de0 2a01300; do
 line=$(grep -E "pc=0+$va\\.\\." "$t/fdes")
 echo "$line"
 end=${line##*..}
 objdump -wd -Mintel --start-address=0x$va --stop-address=0x$end "$n" | sed 's/ <.*//;s/ *$//' >"$t/body"
 grep -E 'mov +esi,0x5|call |cmp |mul |add |0x(60f7b7|456bb0|2e3c0f0|2455370|24e80f0)|mov +ecx,0x(60|48)' "$t/body"
done
for a in 0x60f7b7 0x456bb0; do objdump -s --start-address=$a --stop-address=$((a+16)) "$n" | sed 's/ *$//'; done
cargo build --offline --locked --quiet --manifest-path src/net-utils/Cargo.toml --target-dir "$t"
rustc --edition 2024 -O "$p/diff.rs" -L dependency="$t/debug/deps" --extern net_utils="$t/debug/libnet_utils.rlib" -o "$t/diff"
"$t/diff"
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4} END{print "passed",n}'
done
