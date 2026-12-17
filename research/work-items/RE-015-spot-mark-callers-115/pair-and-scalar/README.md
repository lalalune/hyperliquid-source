# RE-015 #3909 • What surrounds the Spot/Mark name?

Global configuration (constants), Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Independent MIT Rust.

## Evidence

Parent ELF VA ranges are 0x25d67b0..0x25d6a43, 0x3671210..0x36714a3 and
0x50bc2b0..0x50bc543. See offline.log for the replay summary.

Change types: non-ui

Proof of change: The parent packet established four prefix stores but left array
order unresolved. The previous codec wrote only names. PriceKey now appends
the complete successful map for both branches. In raw.log the first family
has complete Capstone instruction bytes. The other two have every direct
call and complete body hashes. Ranges are half-open ELF VAs followed by file
offsets, derived from .text and checked against decoded .eh_frame records.

* At 0x25d67c2 only outer byte 1 falls through. After 81 a1 70 92,
  0x25d6838 reads a little-endian qword at input+8. 0x25d6848 calls
  0x25e9f10 with that value in RDX and vector in RSI. The helper uses
  a positive fixint below 128, then cc/cd/ce/cf and 1/2/4/8 big-endian
  bytes (sign test on DL below 256, comparisons at 100 and 10000 hex,
  high dword test, rotate and byte swaps). Only result word 2 continues.
  0x25d6860 passes input+1 to 0x22e3810. Thus the name is **second**.
* Otherwise 0x25d6881..0x25d68b4 writes 81 a1 73 and 0x25d68c1 passes
  input+1 to 0x2751d30. Byte 1 selects a8 and the immediate at 0x2751d68
  spelling nativePx. All others select aa and the two immediates at
  0x2751da8 and 0x2751db6 spelling usdtUsdcPx. No array or number here.
  The vector fields at +0/+8/+16 act as capacity/pointer/length.
* Three copies per role agree over the full 659/901/519/364 bytes
  respectively after zeroing only each E8 rel32 operand. All 87 targets
  are independently checked against the family table, including growth
  calls. No raw-equal copies within a role. Twelve mutations flip the
  number offset, either child displacement or scalar key and fail comparison.

Test results: tests.log records toolchain and five passing tests including
11 number fixtures across 256 inner bytes and all 255 scalar selectors
across 256 inner bytes and two numbers. Formatting and clippy passed.
Runtime logs: raw.log and tests.log are offline only. No capture executed.

## Reproduce

From repository root, Python 3.12.3 with Capstone 5.0.7, locked crate defaults.

```sh
d=research/work-items/RE-015-spot-mark-callers-115/pair-and-scalar
c=src/node115-spot-mark-codec
python3 "$d/replay.py" | cmp - "$d/raw.log"
rustc -Vv
cargo -V
cargo test --offline --locked --manifest-path "$c/Cargo.toml"
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
cargo clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
```

PriceKey is an inferred name. No assertion of domain units, reachable
invalid tags, source ownership, reserve/error ABI, or original Rust layout.
These are target-to-target comparisons only. No compiled registration,
reproducible release build, relocation closure or new gate requested.
Next trace incoming transfers to the three parent entries.
