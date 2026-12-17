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
sha256sum "$n" "$s"/{Cargo.lock,src/{abci,de,enc}.rs,tests/abci_stream.rs} src/net-utils/{Cargo.lock,src/stream_protocols.rs} src/node115-greeting-encoder/tests/schema.tsv "$p/diff.rs"
readelf -wf "$n" | grep ' FDE .*pc=' >"$t/fdes"
for va in 2ceaf00 232bd60 2cd79c0 232b860 2cd6aa0 2cd6de0; do
 line=$(grep -E "pc=0+$va\\.\\." "$t/fdes")
 echo "$line"
 end=${line##*..}
 objdump -wd -Mintel --start-address=0x$va --stop-address=0x$end "$n" | sed 's/ <.*//;s/ *$//' >"$t/body"
 cat "$t/body"
done
for a in 0x60f800 0x450980 0x60c07c; do objdump -s --start-address=$a --stop-address=$((a+24)) "$n" | sed 's/ *$//'; done
python3 - "$n" <<'PY'
import sys,struct
def dispatch(data):
    return [hex(0x60c07c+v) for v in struct.unpack('<6i',data)]
with open(sys.argv[1],'rb') as f:
    f.seek(0x60c07c)
    data=bytearray(f.read(24))
tags=dispatch(data)
print(tags)
assert tags==['0x2ceaf49','0x2ceb071','0x2ceb051','0x2ceb061','0x2ceb041','0x2ceb0e7']
data[4]^=1
assert tags!=dispatch(data)
print('mutated summary dispatch detected')
PY
cargo test --offline --locked --quiet --manifest-path src/node115-greeting-encoder/Cargo.toml --target-dir "$t"
cargo test --offline --locked --quiet --manifest-path src/net-utils/Cargo.toml --test stream_protocols --target-dir "$t"
cargo build --offline --locked --quiet --manifest-path src/net-utils/Cargo.toml --target-dir "$t"
rustc --edition 2024 -O "$p/diff.rs" -L dependency="$t/debug/deps" --extern net_utils="$t/debug/libnet_utils.rlib" -o "$t/diff"
"$t/diff"
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode" | awk '/test result:/{n+=$4} END{print "passed",n}'
done
