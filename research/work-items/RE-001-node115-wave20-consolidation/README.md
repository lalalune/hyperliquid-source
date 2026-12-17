# RE-001: node115 Wave 20 Consolidation

- Component IDs: `foundation`, `orderbook`, `assets` (first-party); dependency tags `vendored-crates`, `rust-core`, `rust-alloc`, `rust-std`
- Target: node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain (packets): `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`
- Baseline: `research/byte-windows.json` at Wave 19 (`a9158912b`), 58,121 compared windows / 22,324,194 B (26.66533% `.text`)
- Claim status: observation. Every window is a complete `.eh_frame` `.text` FDE authenticated by its packet verifier and re-authenticated by `tools/byte_progress.py::load_coverage`. No target execution, no whole-module or whole-node equivalence.

## Summary

Registers **8,489 windows (+2,745,892 B, 2,548,727 B raw-equal)** from twelve Wave-20 census packets.
Node #115 `.text` comparison rises from 26.66533% to **29.94518%** (25,070,086/83,719,936 B).
Raw-equal positions rise from 24.56485% to **27.60920%** (23,114,402 B).
Unwind starts with a compared window rise from 58,108 to **66,597/135,313 (49.21700%)**.

Packets merge in a fixed priority order, and an earlier packet wins any overlap.
A window is skipped when its id is already registered or its interval overlaps a pre-Wave-20 registry window or a window accepted earlier in this consolidation.
All 839 skipped windows (311,717 B) are **identical-extent** cross-packet duplicates. Each has the same target digest, source body digest, component and dependency tag as the kept copy.
No packet window overlapped the pre-Wave-20 registry. `records.json` lists every skipped id, its blocking window and blocking packet.

| Bucket | Packet | Packet windows / B | Merged windows / B | Merged raw-equal B | Skipped (identical-extent) windows / B |
| --- | --- | ---: | ---: | ---: | ---: |
| `rmp-serde-a` | `RE-005-node115-wave20-rmp-serde-a-census` | 867 / 452,598 | 867 / 452,598 | 426,831 | 0 / 0 |
| `rmp-serde-c` | `RE-005-node115-wave20-rmp-serde-c-census` | 204 / 198,355 | 75 / 106,679 | 101,543 | 129 / 91,676 (vs `rmp-serde-a`) |
| `serde-json-a` | `RE-005-node115-wave20-serde-json-a-census` | 242 / 81,529 | 242 / 81,529 | 73,982 | 0 / 0 |
| `vendored-deps` | `RE-002-node115-wave20-vendored-deps-census` | 534 / 192,641 | 534 / 192,641 | 170,004 | 0 / 0 |
| `fp-l1` | `RE-004-node115-wave20-fp-l1-census` | 16 / 3,991 | 16 / 3,991 | 3,582 | 0 / 0 |
| `fp-base-node-forks` | `RE-012-node115-wave20-fp-base-node-forks-census` | 57 / 19,226 | 57 / 19,226 | 18,142 | 0 / 0 |
| `unattributed-a` | `RE-001-node115-wave20-unattributed-a-census` | 1,571 / 317,587 | 1,560 / 310,110 | 281,118 | 11 / 7,477 (vs `rmp-serde-a`) |
| `unattributed-b` | `RE-001-node115-wave20-unattributed-b-census` | 2,758 / 597,482 | 2,758 / 597,482 | 553,058 | 0 / 0 |
| `serde-core` | `RE-005-node115-wave20-serde-core-census` | 352 / 112,286 | 333 / 107,472 | 97,431 | 19 / 4,814 (vs `rmp-serde-a`) |
| `rmp-serde-b` | `RE-005-node115-wave20-rmp-serde-b-census` | 155 / 142,481 | 143 / 132,353 | 125,064 | 12 / 10,128 (vs `rmp-serde-a`) |
| `serde-json-b` | `RE-005-node115-wave20-serde-json-b-census` | 1,278 / 283,208 | 1,097 / 227,691 | 203,226 | 181 / 55,517 (vs `serde-json-a`) |
| `sysroot-mono` | `RE-002-node115-wave20-sysroot-mono-census` | 1,294 / 656,225 | 807 / 514,120 | 494,746 | 487 / 142,105 (372 vs `unattributed-b`, 115 vs `unattributed-a`) |
| **Total** | | **9,328 / 3,057,609** | **8,489 / 2,745,892** | **2,548,727** | **839 / 311,717** |

### Attribution of merged windows

| Class | Windows | Bytes | Raw-equal B |
| --- | ---: | ---: | ---: |
| first-party `foundation` (`fp-base-node-forks`) | 57 | 19,226 | 18,142 |
| first-party `assets` (`fp-l1`) | 7 | 1,603 | 1,452 |
| first-party `orderbook` (`fp-l1`) | 5 | 936 | 781 |
| dependency `vendored-crates` | 3,315 | 1,312,390 | 1,208,845 |
| dependency `rust-core` | 3,592 | 737,782 | 677,402 |
| dependency `rust-alloc` | 1,511 | 673,479 | 641,672 |
| dependency `rust-std` | 2 | 476 | 433 |

The 69 first-party windows lift first-party `.text` comparison from 4,441 windows / 1,250,538 B to 4,510 windows / 1,272,303 B (1.51971%). None are raw-equal; all are relocation-qualified.
`research/progress.json` `normalized_only_bodies` is synced for those three components only (`foundation` 217→274, `orderbook` 411→416, `assets` 225→232). No gate changed.
Dependency-tagged windows count toward node #115 totals but not as reconstructed first-party code.

## Packet adjustments required for registration

1. **Per-record relocation ownership.** `load_coverage` requires each `['records', i, 'relocations']` record to carry `source_offset` and `source_body_sha256`.
   - `unattributed-a` and `fp-base-node-forks` records lacked those fields, so `make catalogue` failed with `Relocation record belongs to another window`.
   - Both packets' generators (`census.py`) now emit the fields, and their verifiers check them.
   - The fields were added to the committed `windows.json` records from each window's own `source` entry. No window, body or relocation changed.
2. **Overlap baseline.** Packet verifiers and tests that checked "no overlap with `research/byte-windows.json`" now check the pre-Wave-20 registry. They exclude ids with the `node115-w20-` prefix.
   - This applies to the `census.py` of `fp-l1`, `fp-base-node-forks`, `rmp-serde-b`, `rmp-serde-c`, `serde-core`, `serde-json-b`, `sysroot-mono` and `unattributed-a`.
   - It also applies to the matching `tests/test_wave20_*_115.py`, plus `vendored-deps`.
   - `consolidate.py --verify` owns cross-packet de-duplication, and `load_coverage` rejects any overlap in the final registry.
3. Packet `MANIFEST.sha256` files were refreshed for those edits.
4. `tests/test_first_party_byte_census_115.py` accepts the `node115-w20-fp-` first-party id prefix in addition to `node115-fp-`. It also updates the Wave-19 count expectations.

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
(cd research/work-items/RE-001-node115-wave20-consolidation && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_consolidation_115 -v
make catalogue-check
```

## Remaining gaps

- Dependency windows over harness-local stand-in types establish compiled-byte identity for the generic instantiation only. They do not establish the original node type names.
- No component gains a full code/data identity gate. Whole-ELF identity remains unmet.

## Replaying linked allocation, drop and formatting functions

The [RE-002 source link](../RE-002-node115-wave20-alloc-drop-link/README.md),
the [panic-path replay](../RE-002-node115-wave20-alloc-panic-link/README.md),
the [digit table comparison](../RE-002-node115-wave20-num-fmt-link/README.md)
and the [sysroot placements](../RE-002-node115-wave20-mono-link/README.md)
reproduced 2,417 previously unplaced functions, covering 752,395 bytes. The
original verifier failed at `registered == merged` after those placements
because it required the unlinked object fields as the final source.
Reapplying the original merge would also have discarded the linked results.
The verifier now reproduces the original priority plan and records unchanged,
then applies the independently linked archives before the final registry
comparison. Each affected row retains the original source, evidence and
relocation pointers. The original and linked hashes, dependency, size, target
digest, archive bounds and wrong-binding result must agree. No ID, extent,
skip decision or first-party attribution changes.

The same equality check requires replaying the
[deque and vector](../RE-002-node115-wave20-deque-link/) and
[enum drop](../RE-002-node115-wave20-enum-link/) placements.
Their 113 additional callers bring the total to 2,530 functions and
768,943 bytes. The 36 failed enum predictions, all search-only cases
and the helper specialization differences remain in the two packets.
Only the independently placed callers contribute to the count.

[Location order](../RE-002-node115-location-order-link/) predicts
the unwrap references in 12 additional Wave 20 functions (8,893 bytes).
The other 54 records in that archive belong to earlier censuses.
There are now 2,542 placed Wave 20 callers covering 777,836 bytes.

## RE-002 follow-up for node #115

The 22 placement packets in `apply_placements` reproduce 2,546 earlier
partial ranges (677,887 bytes) with 46,431 newly equal positions relative to 1aa5c00fc4. Main at
`6a3d52584b` already had 12 exact selections. Preserving those leaves
2,534 additional complete matches (672,167 bytes) and 30,378 newly
equal positions. The earlier candidates are retained. Linked equality includes target-selected
assignments and does not establish the original Rust types, crate revisions
or independently predicted call targets. All 1,339 retained serde_json
ranges (309,220 bytes) now match. The original census and the 839 rejected
duplicates remain unchanged.

After the registry split in `7df1729940`, the original verifier expected
one contiguous list of Wave 20 rows in the index. This blocked both checking
these placements and updating the registered candidates. The replay now
compares rows by ID across shards and checks every ID and target extent
before writing updated rows in place. The tests cover duplicate IDs and
changed target identities. Reproduce with `python3 consolidate.py --verify`
from this directory and the Wave 20 consolidation and collection peer tests
from the repository root.

The two existing peer replays lost compiler inputs when complete linked
methods became active. The Serde replay fell from 2,099 registered
candidates to 1,241 and the sysroot replay from 199 to 68 before the
upstream peer integration. The historical tests now check linked bodies,
restore 1,106 peer records and, for sysroot, 62 other compiler inputs in a
temporary registry, then run the original comparisons including failures.
The consolidation also checks the 23 selected #3929 records, eight of
which refined earlier placements. Only the previously unresolved
four-byte fields can differ when a linked body supersedes a peer result.

The three hashbrown Wave 20 packets replace 82 unattributed-A candidates
covering 20,970 bytes of node #115. They recover 2,174 previously differing
positions after placement. A match does not distinguish request types
whose generated code and layouts agree. The original rows remain available
as prior candidates.

Replaying the full set on 01575904e0 would also have discarded six #3906
foundation placements. The replay now validates those candidates against
the pinned inputs and checks that only the 12 placed operands changed.
All six rows (1,787 bytes, 37 unresolved operands) remain partial and
receive no additional credit here.

### Retained #3908 asset placements

At `bd9a4d7970`, replaying the 8,489 Wave 20 windows with `consolidate.py --verify`
lost three [asset placements](../RE-004-i3908-assets-relocations/README.md).
For each 270-byte FDE at `0x2c579f0`, `0x55ccf60` and `0x55cd070`, the operand
at offset 266 reaches the unwind PLT entry at `0x63f0a50`. Restoring this
operand retains the three existing comparisons and their original compiler
candidates. Four relocations per body remain open. No window or gate is added.
