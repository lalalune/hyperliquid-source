# RE-010 #3914 · Which record bytes survive the identifier gates?

L1 shared, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 42d1db7fad3e3ca18eaf8d2a61965dfec19f8e5e. ELF VAs throughout.

## Reproduce

From root on Linux with rustc and Cargo 1.95.0, Python 3.12.3,
pyelftools 0.33 and GNU binutils 2.42. The script runs only source-built
Rust. It uses the existing locked Cargo crate and the sibling offline
rustc build. Fresh scratch output goes into work/i3914/projection.

```sh
D=research/work-items/RE-005-node115-event-context-id/record-projection
bash "$D/replay.sh"
for bounds in 51fbe10:51fbf68 51fc5d0:51fc74a 51fc750:51fc8e5; do
  objdump -d -Mintel --start-address=0x${bounds%:*} --stop-address=0x${bounds#*:} artifacts/node/115/hl-node
done
```

## Evidence

Change types: non-ui

Proof of change: The previous [caller experiment](../record-callers/raw.log)
validated three call edges but did not exercise the resulting records.
The new src/node115-event-context-id/ledger_record.rs maps captured
fields and separately supplied pointees to the stores visible at entry
to 0x51ca4e0. It follows the existing paired.rs integration-test pattern.
The replay requires byte-for-byte reproduction of the sibling log including
FDE bounds and all 1127 target bytes before comparing records.

The zero-minus-sink overflow branch skips generation only for 2^63.
For the first shape, amount and token are at +16 and +24, for the
others at +0 and +8. All use the 344-byte token stride and byte +73.
The table referenced at 0x51fbef1, 0x51fc6bb and 0x51fc84a starts at
0x7cab68. Repeated multiplication matches all 256 binary64 entries.
At record +0 the high bit is set with variant 0, 1 or 2. The scaled
amount starts at +8. The first 20-byte field starts at +16. Variant 1
adds a second at +36 and flag at +56. Variant 2 stores its flag at +36.

The first two RCX record bases are rsp+0x30 and the third is rsp+0x50.
The first two identifier calls write at rsp+0xf8. The third copies
two lanes from rsp+0x10 to rsp+0x118 at 0x51fc856..0x51fc870.
All place 32 bytes at record +200 and context[96..108] at +232.
The third tests the +53 byte before testing the context tag. Nonzero
suppresses the identifier. The second flag does not. Names are inferences.

Test results: 17 tests in each profile. For 239 frozen zero-third-word
rows (113 arithmetic, 51 ABI, 75 MessagePack), the integration test
checks four tags, all three layouts and flags 0, 1 and 255, including
unchanged fill. Noncanonical flag values test the observed machine
branch only. Empty-table and disabled-sink controls cover index extremes.
The separate [probe](compare.rs) checks typed record field offsets and
compares 24576 projections against the linked Rust constructors, including
2^53 rounding boundaries, the high bit, u64::MAX and every target divisor.
The typed constructors share the identifier algorithm. The frozen vectors
supply the independent identifier check.

Runtime logs: [offline.log](offline.log) includes source and fixture
hashes and a rejected one-bit mutation of the first divisor in scratch.
Elapsed times vary.

## Limits

No new window registration or gate. The module is included by path,
outside the crate's public API. Unwritten bytes retain test fill without
assigning meaning to native padding. MissingToken reports the panic edge
without projecting private stack writes. Sent denotes dispatch only.
No clock, unwinding, ownership or sink side effects are implemented.
The identifier helper still differs in extent. Next test an integrated
send with the typed recorder from RE-010-i3917-block-event-drain while
preserving all three caller comparisons.
