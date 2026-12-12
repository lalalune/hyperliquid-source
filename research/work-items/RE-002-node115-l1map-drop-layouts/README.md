# RE-002 · Resolving the rejected L1Map drop calls

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [first comparison](../RE-002-node115-l1map-nested-drops/README.md)
retained 168 failed predictions. Can different layouts explain the
calls while keeping the original drop instructions and source edges?

## Observations

Each of those 168 complete FDEs has one byte-exact match in the new
search. The 168 calls reach 21 distinct iterators. These are Rust
`core` and `alloc` dependency results. The layouts are examples that
produce the code. Original key and value types and caller ownership
remain open.

| Key in probe | Value in probe | Drops | Bytes | Example caller → iterator |
| --- | --- | ---: | ---: | --- |
| `[u8; 20]` | `[u64; 9]` | 49 | 8,379 | 0x187fe30 → 0x2448aa0 |
| `u64` | `[u64; 3]` | 44 | 6,820 | 0x187e300 → 0x2441210 |
| `u64` | `u8` | 31 | 4,805 | 0x1882290 → 0x24441a0 |
| `[u64; 2]` | `[u64; 2]` | 12 | 1,860 | 0x1879490 → 0x244be40 |
| `u64` | `[u8; 21]` | 11 | 1,705 | 0x1879b50 → 0x244dbc0 |
| `[u64; 2]` | `[u64; 4]` | 7 | 1,197 | 0x30110e0 → 0x39109c0 |
| `u64` | `u32` | 6 | 930 | 0x18ab2b0 → 0x2450bb0 |
| `[u32; 3]` | `[u64; 4]` | 4 | 684 | 0x30338f0 → 0x390b960 |
| `u64` | `[u64; 5]` | 3 | 513 | 0x300c320 → 0x390c0c0 |
| `u64` | `u64` | 1 | 155 | 0x46eb3e0 → 0x3908620 |

For example, a 96-byte deque stride is consistent with both the
original 96-byte payload and a 92-byte payload with padding. The
tree arm separates these cases. At 0x2448ae0 the length load uses
+0x3fe, consistent with 11 × 92 + 10. At 0x2448b23 the edges begin
at +0x400. The previous 96-byte payload produced +0x42a. In a
different case, the original `u64, u64` layout works at 0x46eb3e0
but the nearest copy of its iterator was wrong.

## Comparison and controls

1. [The Rust probe](probe.rs) emits the owning map and tuple drops
   and their actual iterator references. The ten layouts use two
   codegen units. A second profile with 16 units retains the two
   32-byte layouts with 8-byte alignment and no padding. This gives
   a different branch layout for the iterator at 0x2f0a890, used by
   0x2ee7f30 and 0x2f12af0. The profiles and layout hypotheses were
   chosen after inspecting failures. Uniqueness is limited to this
   set of compiler outputs.
2. [The replay](rebuild.py) compares every same-length .text FDE
   to the twelve iterator definitions. Only the compiler's four-byte
   relocation fields are omitted during discovery. Of 34 candidates,
   28 have at least two agreeing references within 64 KiB. Six have
   none and are excluded from placement. All 198 outside references
   are disjoint from the 34 candidates and the 168 drops. Decode both
   RIP-relative LEAs from these other functions using the offsets
   in the [Wave 20 evidence](../RE-002-node115-wave20-mono-link/README.md).
   Compare the referenced Rust filename, length, line and column to
   each compiler record. The GOT slots resolve through the authenticated
   allocator and panic targets.
3. For each previous rejection check the original compiler archive,
   failed prediction and exact difference offsets. Take **every**
   matching complete unlinked drop definition and all validated copies
   of its specific iterator in the same build. Encode PC-relative
   displacements from these addresses before comparing the drop.
   The [report](comparison.json) retains all 1,208 outcomes with source
   symbol, profile, destination, digest and differing offsets. Choosing
   the nearest eligible destination across layouts would pass only 89
   of 168. There are 1,040 failed alternatives.
4. The 196 accepted functions have no masks. Before placement 50,862
   of 53,000 bytes agree. After placement all agree, including 336 GOT
   references, 56 source locations and 168 direct calls. Compare unwind
   programs, CIEs, the personality slot and 28 exception tables. Raw
   frame records and their address fields remain separate from .text
   credit. Each one-byte destination change, first-opcode change and
   one-byte boundary shift fails.

## Registration and replay

Against `986b9b799`, 77 new drops add 12,479 compared bytes. Another
53 drops and seven iterators covering 14,893 bytes previously required
relocation masks. Their prior compiler bodies and relocation records
are retained. The other 59 functions were already exact. Net raw
equality increases by 13,090 bytes. No acceptance gate changes.

The first registration check rejected the 53 Wave 20 updates with
`registered Wave-20 windows differ from the merge plan`. The existing
placement replay now reads this archive as a second layout packet,
requires the original compiler hash and checks the new bytes. The
8,489 included records and 839 exclusions in the original merge plan
remain unchanged.

Use Rust 1.95.0 for x86_64-unknown-linux-gnu, the locked offline
jemallocator crates, Python 3.14 and Capstone 5.0.7. Supply a fresh
build directory. No generated probe or captured code is executed.
[The second clean build](replay.txt) reproduced both compiler archives
and the full report.

```sh
p=research/work-items/RE-002-node115-l1map-drop-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/drop-layouts-replay
python3 -B -m pytest -q tests/test_first_party_byte_census_115.py -k rejected_map_drops
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
```
