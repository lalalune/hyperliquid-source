# RE-010 HIP-3 stake unit counter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the exchange's DEX count reproduce the complete iterator at virtual
addresses 0x292deb0..0x292dfee? This packet contains a separate Rust ABI
probe for one of the 17 business FDEs in the
[closure inventory](../RE-010-node115-exchange-closure/). Production
behavior is in `src/exchange/src/stake_requirement.rs` and the
[stake gate replay](../RE-010-node115-exchange-stake-gate/).

## Observations

Entry 0 of the signed table at 0x60aeec leads to 0x2c58c9f. The
multiplication by 0x510 and base load use owner +0x7d0 and +0x7c8.
The caller passes the iterator limits, address, flag pointer and owner
in five consecutive words starting at RSP+0x60. RSI also holds
0x644d8b8 at 0x2c58ce1. The loop overwrites RSI before use.

The marker comparison at 0x292df00 skips exactly the signed minimum at
row +0x378. Otherwise the loop copies the address at [row +0x4a0]+0x70
and the requested address into two temporaries. It compares 16+4 bytes.
A mismatch contributes zero. For a match, tag 3 at +0x468 contributes
zero and tags 0 and 2 contribute one. Tag 1 contributes zero on override.
Without override it uses the twelve bytes of deployment time at +0x45c.
0x292dfb7 calls 0x2c59360. XOR with one inverts the strict comparison,
including equality in the count. The calendar paths use 0x162a9a0
and 0x16290d0 via slots 0x64e0f78 and 0x64e0aa0.

## Reconstruction and comparison

[The ABI probe](count.rs) represents the optional deployer explicitly.
Its schema reference is valid even on a skipped Main row. The node replay
places zero at that offset on Main to detect accidental dereferences.
The cooldown adapter passes its borrowed timestamp through `black_box`
to keep a stable reference boundary. It evaluates the exchange clock.
The verifier checks the local relocation against that adapter's FUNC
and resolves the linked destination independently.

A direct saturating add produced 311 bytes, matching the behavior but
missing the second conditional move. Explicit overflow detection with
a saturating fallback produced 318 bytes twice. Both are independent
source hypotheses. The probe leaves the production accumulator alone.
[bindings.json](bindings.json) includes the raw target and shorter
alternative, plus both sets of relocation records. [rebuilt.hex](rebuilt.hex)
contains the full selected FUNC. Only the PLT32 field at +0x108 is
excluded. All 314 other bytes agree, with 315 of 318 raw bytes equal.

## Evidence

- Change types: non-ui
- Test results: 1,284 inputs in both override modes gave 2,568 equal
  results. Override changed 470 pairs. Inputs include the empty range,
  six marker values, all single-bit address mismatches, leap seconds,
  signed and extremal years, nanosecond boundaries, and mixed lists
  up to 64 rows. All 84 counter instructions and all 72 cooldown
  instructions were visited. No external call stub was needed.
- Proof of change: the compile comparison rejects every one-byte change
  across the 318-byte target, including all four displacement bytes.
  Ten semantic changes in the decoded target change a compared count.
  A separate synthetic check seeds R14 to its maximum at 0x292df67.
  Inverting the last carry condition then changes the result from
  u64::MAX to zero. A real addressable DEX slice cannot attain this count.
- Runtime logs: [validation.txt](validation.txt) includes commands,
  build and verifier results. Run
  `python3 -B research/work-items/RE-010-node115-exchange-hip3-count/verify.py`
  from the root with cached dependencies for Rust 1.95.0. The verifier
  writes the objects and raw streams to `work/exchange115/hip3-count/`.

The selector, cooldown and calendar functions receive no additional
byte credit here. Recovering the exact 273-byte cooldown body remains
open. This check does not establish original type names, the unobserved
row fields, arbitrary invalid inputs, whole-exchange coverage or ELF
equivalence. No captured executable was launched.
