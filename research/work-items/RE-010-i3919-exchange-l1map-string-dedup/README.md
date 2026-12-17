# RE-010 #3919 · String-key L1Map deduplication

Does the exchange try-collect probe also reconstruct the helper called at
`0x2cfcf66`? The Linux x86-64 node #115 FDE
`0x231a5e0..0x231a796` matches the entire source function outside four
bound GOT displacements. Commit 166a594cb0 registered
the same **rust-alloc dependency** as `node115-xcopy-231a5e0` while this
comparison was pending. This packet independently checks its original
source slice, target digest, four relocation records and exact GOT
destinations against two fresh builds selected through the lower-half
caller. It adds no window or first-party bytes. Exchange identity stays open.

## Observations

The authenticated input is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The three direct calls in
[offline.log](offline.log) connect the outer FDE at `0x28cd7a0` to
`0x27854b0`, then `0x2cfcf00`, then this helper. The verifier follows the
corresponding source FromIterator relocation at +103 to select the exact
dedup_by symbol in the post-ThinLTO objects.

The source is the [MIT Rust probe](../RE-010-i3919-exchange-l1map-try-collect-outlined/probe)
from c3f370c1e8, unchanged at base 59fce53986. The comparison uses
Rust 1.95.0 release with overflow checks enabled and 16 codegen units.
Only the relocatable object is inspected. Unresolved probe symbols are
allowed at link time and no output library or captured binary is run.

[bindings.json](bindings.json) records the target bytes, all four RELA
fields and the raw comparison against [rebuilt.hex](rebuilt.hex).
422/438 bytes are raw equal. All 422 outside the four 4-byte GOTPCREL
fields match. The unlinked source retains zeros there. Offsets 137 and
323 reference the bcmp import through GLOB_DAT at `0x64df9f8`. Offsets
201 and 401 reference _rjem_sdallocx through `0x64df4a0`, RELATIVE to
the FDE at `0x635de30`. Both slots lie in .got. The controls change each
target byte in turn and substitute the other valid slot or source symbol
at every relocation. They also shift each expected call destination by one.

## Interpretation and limits

The probe sorts (String, u64) rows and swaps equal-key rows before
deduplication, preserving the last value. The match supports that layout
and operation. The original value type and ownership of the outer caller
remain unknown. The caller at `0x2cfcf00` still needs its two cleanup
blocks reproduced in target order. No parent match or gate change is claimed.

## Reproduction

Run from the repository root on Linux x86-64.

```sh
python3 research/work-items/RE-010-i3919-exchange-l1map-string-dedup/verify.py
python3 tools/byte_window_overlaps.py
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml
```
