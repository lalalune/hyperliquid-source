# RE-004 #3913 fees | Which fold result reaches the two volume gates?

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base and reference `d0b5c8bdef014159c25d1da2259590800f11c4f0`. This supersedes the parent packet's raw lane and 0x119 branch attribution.

## Evidence

Change types: non-ui

Proof of change: target.log checks three PC-relative .eh_frame ranges, disassembles the full fold and both caller excerpts, and pins the branch and register encodings with single-bit corruption controls. Addresses are ELF VAs. The 0x2a8ae60 fold adds spot +0x40 to the perp +0x50 sum in RAX at 0x2a8afec. Carry goes to 0x2a8b048 with Location 0x6492e68 (scaled_vlm.rs:16). RDX holds the second sum, with carry to 0x2a8b06d and 0x6483fe0 (raw_vlm.rs:17). Even that report saves and restores RAX. Names follow the relocated file paths.

* 0x2c2cb79 calls the fold. Unsigned RAX >= 100000000 jumps past error 0x11d. A smaller value converts exactly to double before division by 100.0 at 0x459498, stored at result +8. Rust returns the payload.
* 0x2c595cb saves the master RAX in R12. Null or zero length skips the loop. For each 0x40-byte row the key at +0x18 feeds the call at 0x2c5961a. Carry on RAX + R12 reports via 0x64e4ea8 and saturates before continuing. The unsigned JBE at 0x2c59672 skips the 0x119 store on equality or below. Rust now returns the explicit error word above the ceiling. Ok only means the volume check passed.

Test results: 14/14 paired cases match after the change, 0/14 before. before.log interprets the old boolean as true for passing its documented minimum and maps false to 0x119 for comparison. This convention is an assumption about the old API. The first two rows hold raw and scaled equal to isolate direction. Other rows separate lanes, compare exact binary64 payload bits and check carry counts. Columns are scaled, raw, subaccount scaled, expected cancel payload or ok, expected combined tag or ok, expected reports, then actual outputs. The probe uses the existing Rust fold on a spot row and supplies the subaccount scalar separately.

Runtime logs: target.log, before.log, after.log and tests.log. Run from repository root with tools listed in target.log. To reproduce before.log use this packet on the base with `bash "$p/check.sh" --cfg before` (expected exit 1). Current commands follow.

```sh
p=research/work-items/RE-004-node115-fee-solvency-and-vlm-gates/scaled-return-branches
python3 "$p/replay.py"
bash "$p/check.sh"
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q
python3 -m unittest tests.test_fee_solvency_and_vlm_gates_115 tests.test_fees_vlm_accounting_115 tests.test_fees_closure_115
```

## Limits

The static oracle reads CMP immediates, branch opcodes, divisor and error word directly. It assumes resolved inputs, returning diagnostics and default binary64 rounding. Only independent Rust runs. No masks, compiled-window registration or gate claim. The API changes in src/node115-fees include both input types, constant names and the combined return type. No other source consumers found. Map lookup, full errors, later action checks, timing and native ABI remain open. Next check the sibling fold identified in the fees closure inventory for the same lane choice.
