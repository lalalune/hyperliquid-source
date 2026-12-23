# RE-009 #3910 · Restore-height writer call destinations

Component `storage`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout `f4e5fbc811a78e03a8e687943a2c8276e93a1d5f`.
The shared checkout moved to `ba795cb0008e1b81050d2b19c43dc3b44dfcd76b`
for replay. The tracked inputs pinned in [records.json](records.json) were unchanged.
Scope is one existing first-party code window. All addresses are linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The restore call at `0x446878f` (`e8 8c 6b dc ff`) reaches
`0x422f320..0x422f662` (FDE `0x1298338`). The [original Rust build](../RE-009-node115-checkpoint-savep/)
matched 770/834 bytes. [Wave 4](../RE-009-i3910-storage-relocations-wave4/)
placed nine fields for 805/834. The new replay predicts all nine remaining
fields outside the measured caller, then checks **834/834 bytes**, zero
masks. One placed match, zero residual mismatches, zero new windows.
The earlier packet reported observed destinations. The new result tests
whether separate compiler evidence predicts the actual displacements.

| Field offsets in caller | Predicted operand VAs in order | Basis |
| --- | --- | --- |
| 251, 261 | 0x4659e5, 0x159fca0 | Extension bytes and comparison from sibling savep |
| 340 | 0x3d517e0 | Both unsigned-element calls agree |
| 432 | 0x4301950 | Closest matching decimal writer |
| 498, 532 | 0x64e0028, 0x64e09e8 | Sibling GOT slots resolve to 0x15020f0, 0x15024a0 |
| 642, 743 | 0x422f740, 0x422f670 | Sibling error closure symbols, reversed order |
| 673 | 0x43bd910 | Closest matching reserve helper |

Test results: Two offline rustc builds and replays passed. Each rejected nine
one-byte destination shifts, five alternate destinations including actual
other helper copies, every single-position low-bit flip and both end truncations.

Runtime logs: [validation.log](validation.log) records versions, commands and
results. [records.json](records.json) retains the compiler, Wave 4 and final
bytes, original RELA fields, predictions, FDEs and alternatives. No captured
program or probe was run. Repository-wide checks belong to the coordinator.

## Implementation and comparison

[replay.py](replay.py) reuses the [snapshot ELF reader](../RE-009-i3910-a-snapshot-vectors/verify.py)
and the archived Rust object excerpts, with source pins in the records.
It checks full FDE extents and Capstone operand boundaries. The original
relocations use PC32, PLT32 or GOTPCREL with addend −4. Each value is
destination minus field VA minus four, encoded as signed little-endian i32.
The first nine placements are inherited from Wave 4 and replayed against
the registry. The remaining predictions use no displacement from this caller.

The sibling at `0x422f030` matches its full 740-byte Rust template outside
the compiler fields. Six names match exactly across the two instantiations.
For the MessagePack arm, the [316-byte Rust unsigned element](../RE-001-i3914-l1-shared-rebuild-token-pair/)
at `0x41d2670` has two write_uint relocations. Calls at `0x41d26fc` and
`0x41d2745` agree on `0x3d517e0`. That predicts `e8 68 23 b2 ff` at
`0x422f473`. Its callee invokes fixed u16/u32/u64 writers once each,
finish_grow twice and the same reserve helper three times.

[reserve.rs](reserve.rs) instantiates the sysroot helper for byte and height
vectors using rustc directly, without Cargo dependencies or linking. The
142-byte section matches 130 bytes raw and all 130 outside its three RELAs.
The two handle_error references resolve through `0x64df498` to `0x141e264`.
The inner call reaches `0x43bd550`. These three bindings are observations.
For the decimal and reserve calls, choosing the closest matching FDE by
absolute start distance is a layout inference. There are 17 and 35 matching
templates respectively. The final byte comparison tests that choice.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.14.10,
Capstone 5.0.7 and GNU ar 2.47. The original savep Cargo.lock and build
settings live in the linked packet. Only the small reserve library is
recompiled here. Scratch stays under `work/i3910-pair-a/`.

```sh
p=research/work-items/RE-009-node115-i3910-pair-a
sha256sum artifacts/node/115/hl-node
CARGO_BUILD_JOBS=1 python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

The writer call is placed. Its 626-byte body remains open. Exploratory
fallible-writer builds produced 640 and 370 bytes for the dispatch function
and were discarded as unequal extents without aligning or masking them.
The earlier [598-byte mismatch](../RE-001-i3914-l1-shared-rebuild-uint-writer-context/)
also stands. File publication behavior, allocator internals, exception
metadata, complete data identity and storage-wide identity remain open.
No registry or gate change requested. Next recover a writer build preserving
both fallible growth calls and all three defensive reserve calls.
