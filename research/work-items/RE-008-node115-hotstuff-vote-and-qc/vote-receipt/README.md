# RE-008 #3926 · Incoming vote round checks

Linux x86-64 node #115, consensus, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base 4b57a642b8a5a6c88d9ce2615250aa4c0107a62d, retested on
89ec15dde8b9e867aac4ebca3370983408689b74 (including the upstream packed block time change).

## Evidence

Change types: non-ui
Proof of change: Independent Rust in `src/node115-consensus/src/voting.rs`
connects two stale checks around admission and the signer update. The base
lacked this receipt path. The existing outbound vote method is unchanged.
Test results: Both receipt tests and all 131 crate tests passed offline on
stable 1.97.1. The vendored dependencies emitted cfg warnings.
Runtime logs: before.log contains the base compiler errors with the new
test. after.log contains source hashes, focused output and full totals.
mutant.log records both failures after changing two strict comparisons to
inclusive ones in an ignored copy. trace.log contains selected ELF VA
instructions with raw bytes, FDE extents, data and relocations.

## Observations and interpretation

* Jump table 0x61612c entry 3 targets 0x2e0b61c within the event handler.
  R12 from message +0x38 keys the lookup at state +0x6d0. The same word
  occupies +0x30 in the input to 0x27865d0. That wrapper uses variant 1,
  then copies 0xa8 bytes unchanged to result +8 on success. This identifies
  the vote round, distinct from +0x40 used for stake selection.
* A miss clears BPL. A hit adds the f64 at 0x458d18 (0.02 seconds) to the
  12-byte row via 0x1570f30, the packed addition path in
  RE-008-node115-vote-time-emulation. SETL then SETB on the clock at
  +0xb9c establish strict lexicographic order. Only a clock before the
  cutoff skips the unsigned current-round test at 0x2e0ddc4.
* On success the result at rsp+0x50 yields round at +0x88, stake selector
  at +0x98 and signer at +0xa0..+0xb3 (stack offsets). The +0x988 map
  uses the same entry helpers as ../timeout-signer-round. CMOVAE and
  CMOVBE store max(previous, min(current, vote)) before SETB compares
  vote with +0xae8. NOT BPL and TEST suppress this second stale exit
  under the same cutoff. Both exits go to 0x2e0f46b. Otherwise 0x2e0e9e3
  passes the selector to 0x595e5c0 via 0x64e64b0.
* The name qc_times is inferred from 0x2e1023a passing this map, round
  and clock to 0x2cad590 immediately before QC processing at 0x2e1024b.
  Callers supply valid logical rows and the admission check. The tests
  use synthetic admission results and separate the two floors to exercise
  the second branch without assuming that state is normally reachable.

## Reproduce

From the repository root after make index fde-index, using Bash, GNU
binutils 2.42 and Python 3.12.3. The trace omits symbol annotations and
collapses whitespace. No operands are masked.

```bash
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
objdump --version | head -1
grep -E '^0x(2e098e0|27865d0|2caccd0|1570f30|2cad590)\s' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '^0+(64e1018|64e64b0|64df508|64e0f70|64e0f78|64e0aa0) '
python3 - <<'PY'
import struct
with open('artifacts/node/115/hl-node','rb') as f:
    for va, fmt in [(0x616138, '<i'), (0x458d18, '<d')]:
        f.seek(va)
        data = f.read(struct.calcsize(fmt))
        x, = struct.unpack(fmt, data)
        print(hex(va), data.hex(), hex(0x61612c+x) if fmt == '<i' else x)
PY
objdump -d -w -Mintel --start-address=0x2e098e0 --stop-address=0x2e11140 "$b" |
  grep -E '^ 2e(09959|099a2|0a3ed|0a47e|0a485|0a489|0a48c|0b61c|0b6[2-9ab].|0dd[bcd].|0de14|0de9.|0dea2|0dee1|0def.|0df3.|0e8e.|0e8f6|0e97c|0e9[89abcd].|0e9e[03]|0f46b|101f5|102[01234].):' |
  sed 's/ <.*//;s/[[:space:]]\+/ /g'
objdump -d -w -Mintel --start-address=0x27865d0 --stop-address=0x2786715 "$b" |
  grep -E '^ 2786(5e4|60c|61a|658|65c|671|675|67d|683|703):' |
  sed 's/ <.*//;s/[[:space:]]\+/ /g'
```

Run the focused command with only the new test on the base for before.log.
Run both commands with the implementation for after.log.

```bash
c=src/node115-consensus
export CARGO_TARGET_DIR=work/receipt/verified
cargo +stable test --offline --locked --manifest-path "$c/Cargo.toml" --test vote_receipt
cargo +stable test --offline --locked --manifest-path "$c/Cargo.toml"
```

For the negative control use a fresh ignored directory and expect exit 101.

```bash
export CARGO_TARGET_DIR=work/receipt/target
m=work/receipt/mutant
mkdir -p "$m/tests"
cp -R "$c/src" "$c/vendor" "$c/Cargo.lock" "$m/"
sed "s|path = \"../node115-|path = \"$PWD/src/node115-|g" "$c/Cargo.toml" > "$m/Cargo.toml"
cp "$c/tests/vote_receipt.rs" "$m/tests/"
sed -i 's/rounds.clock < packed_add_subsecond/rounds.clock <= packed_add_subsecond/;s/vote.round < rounds.last_voted_round/vote.round <= rounds.last_voted_round/' "$m/src/voting.rs"
cargo +stable test --offline --locked --manifest-path "$m/Cargo.toml" --test vote_receipt
```

Static prefix only. No captured execution, crypto implementation, physical
map equivalence, compiled comparison, helper closure or gate claim. Next
trace the downstream accumulator at 0x2e10171 and its no-QC exit.
