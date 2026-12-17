# RE-005 serialization | GossipRpcResponse status round cursor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base 3c6247f897a87e8b44e247e16845c11f529dedf7 and refreshed base
ed06bcf7265d2c355e5710e12d37a2318b367ffd have identical codec sources.
Only `src/bincode-fork/tests/response_wire.rs` changes outside this packet.

## Evidence

Change types: non-ui
Test results: Cargo and rustc 1.97.1, 5/5 response tests in debug and release,
101/101 full debug codec tests. Commands and hashes in before.log and after.log.
Proof of change: The prior three response tests passed even with both cursor
mutations below. Both new tests fail on that same copy (control.log) and pass
on the existing decoder. No production defect observed.
Runtime logs: before.log, control.log and after.log cover offline Rust only.
static.log checks the ELF against the existing raw instruction records.

## Static observations and interpretation

ELF VAs in [the response trace](../static.log) show tag 2 at 0x5aac7fb
and outer Some calling 0x5aabd20 at 0x5aac886. After four scalar calls,
0x5aabe12 stores the advanced cursor before checking the inner option.
One calls 0x5821250 at 0x5aabe33. Errors return via 0x5aabf22 without
restoring the slice. For the seven-byte prefix [2,1,1,2,3,4,1], the
limited decoder charges 4 + 1 + 32 + 1 + 8 = 46 before the round read.
A limit of 45 leaves the scalar marker unread.

[Scalar trace](../../vector-prefix-diagnostics/static.log) and static.log
show the split at 0x5821281. Through eight remaining bytes the indirect
call via 0x64e6c38 reaches 0x58225c0. Empty input needs one byte.
Otherwise 0x58225d9 and 0x58225dc commit just the marker. Table 0x935c24
routes 251/252/253 to total widths 3/5/9. On shortfall 0x582264c subtracts
the original remaining length, leaving the partial payload untouched.
With nine bytes available, table 0x935bdc selects the fast path for 251–254.
For 254/255 the fast errors skip both cursor stores and pass expected 2
(U32) instead of slow 3 (U64) to 0x5822700. Found values are 4/12.
The tests check both sides of this boundary, all 14 partial payloads,
exact and trailing inputs, typed errors, charge and unread suffix.

## Reproduce

Bash from the repository root after `make fde-index`. Compare the 581 raw
instruction lines in five unwind ranges with no operand masks. The additional
u32 charge excerpt and tables are in static.log.

```bash
w=$(mktemp -d work/round.XXXXXX)
out=$w/fresh
ref=$w/prior
set -eu
p=research/work-items/RE-005-node115-bincode-fork-codec
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
objdump --version | head -1
readelf -rW "$b" | grep -E '^00000000064e(6c38|7f78) '
for pair in 5aac7c0:5aacc22 5aabd20:5aabf7a 5821250:5821335 58225c0:58226fc 5822700:582270e; do
  grep -F "0x${pair%:*}"$'\t'"0x${pair#*:}" work/index/node-115-fde.tsv
  objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" |
    grep -E '^ [0-9a-f]+:' >> "$out"
done
grep -Fxf "$out" "$p/gossip-response-wire/static.log" > "$ref"
grep -Fxf "$out" "$p/vector-prefix-diagnostics/static.log" >> "$ref"
cmp "$out" "$ref" && wc -l "$out"
objdump -wd -Mintel --start-address=0x5821164 --stop-address=0x582116f "$b"
for a in 935bdc 935c24; do
  objdump -s --start-address=0x$a --stop-address=$((0x$a+16)) "$b"
done
```

Run the clean Cargo commands in after.log. For the negative control use
the same shell. In a temporary copy, leave truncated markers unread and
always consume invalid markers. The second run should fail both new tests.

```bash
base=ed06bcf7265d2c355e5710e12d37a2318b367ffd
s=src/bincode-fork
t=$s/tests/response_wire.rs
m=$w/bincode-fork
mkdir -p "$m/tests"
cp -r "$s"/{src,Cargo.toml,Cargo.lock} "$m/"
for dep in $(awk -F'"' '/^name = "node115-/{print $2}' "$s/Cargo.lock"); do
  ln -s "$PWD/src/$dep" "$w/$dep"
done
sed -i '649s/usize::from(slow)/0/;661s/usize::from(slow)/1/;668s/usize::from(slow)/1/' "$m/src/de.rs"
git show "$base:$t" > "$m/tests/response_wire.rs"
export CARGO_TARGET_DIR="$PWD/$w/control-target"
cargo +stable test -q --locked --offline --manifest-path "$m/Cargo.toml" --test response_wire -- --test-threads=1 --format pretty
cp "$t" "$m/tests/"
cargo +stable test -q --locked --offline --manifest-path "$m/Cargo.toml" --test response_wire -- --test-threads=1 --format pretty || test $? = 101
```

Scope is the standard limited SliceReader and the fifth scalar of tag 2.
No captured execution, compiled identity, ABI or gate claim. The four
preceding field units remain unknown. Next check whether the caller
retains or discards the remaining slice on a status failure.
