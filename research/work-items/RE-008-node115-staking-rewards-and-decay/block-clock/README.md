# RE-008 #3928 · Block time for stake decay and reward buckets

Staking on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 42822704fb29b204b0a56cedf9742164821888de. MIT implementation
src/node115-staking/src/rewards.rs and tests/block_clock.rs. The previous
API took precomputed milliseconds. before.log records rejection of the
new block input test on that base.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), same Cargo.lock, Python 3,
Capstone 5.0.7, GNU readelf 2.42. Generate the FDE TSV with make fde-index
if absent. Static ELF reads only. The tests run independent Rust.

```sh
p=research/work-items/RE-008-node115-staking-rewards-and-decay/block-clock
python3 "$p/check.py" | diff - "$p/clock.log"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test block_clock --test epoch_rate_input --test reward_rate_115 --test jailed_history --lib
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --release --test block_clock
```

## Evidence

clock.log contains the dispatcher hash, selected instruction bytes and
the RELATIVE entry resolving 0x22eda47 through 0x64e4f40 to 0x3c3f780.
ELF VAs in .text map to file offsets by subtracting 0x1000. FDE 0x1244304
ends at 0x3c403f7 exclusive. Loads at 0x3c3f7a1 read three dwords at
+0x60/+0x64/+0x68. Arithmetic shift 13 extracts a signed year. Bits
4 through 12 supply ordinal. The nonpositive path adds 400-year cycles
and compensates by 146097 days per cycle. 0x3c3f839 subtracts 719163.
The multiply and shift at 0x3c3f857 truncate nanos to milliseconds.
Signed positive selection at 0x3c3f879, 0x3c3fa17 and 0x3c40287 follows
addition of the fraction, including extended leap-second fractions.
The three unsigned division guards feed the existing bucket updates.

## Comparison and limits

Rust uses Gregorian day counts with Euclidean division. The independent
static calculation uses decoded multiply and shift operands from the
first conversion. All 13 rows times 16 flag patterns agree. Mutating
one bit in the epoch offset, fractional shift and year shift changes 9,
6 and 11 of the 13 rows respectively. tests.log records 41 debug passes
and one release pass, including rollback, century and 32/64-bit boundaries.
The synthetic flag sweep checks ignored bits without assuming all encodings
are valid dates. Inputs assume nonzero periods. Zero-divisor faults,
handler side effects, unwind and full dispatcher identity remain outside
this comparison. No byte masks, registration or gate proposed. Next
check stage and distribution writes against the same history tick.
