# RE-001 / RE-002 · L1Map entry dispatch and collection calls

Foundation utilities #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the Rust specialization for a map entry predict **both** direct call
destinations before comparing the placed caller? This covers 62 method
windows from [Wave 5](../RE-001-node115-foundation-l1-map-byte-matches/README.md)
and 45 from [Wave 20](../RE-012-node115-wave20-fp-base-node-forks-census/README.md)
labelled `Entry::or_default` or `Entry::or_insert`. They were already
counted with relocations masked. The occupied replacements from
[the preceding comparison](../RE-001-node115-l1map-entries/README.md)
are outside this set.

## Observations

Three separate callers provide the two collection calls and a shared
bounds failure path. Each row below comes from a distinct .text FDE
outside the 107 inputs. The addresses are ELF VAs in hex.

| Caller | Tree call target | Queue call target | Message | Location |
| --- | --- | --- | --- | --- |
| 2424a20 | 26d6dc0 | 24bb6e0 | 5ee15f | 642faf0 |
| 3f14dc0 | 3707f60 | 45496c0 | 7c624d | 647dc88 |
| 4da3d30 | 51f4990 | 57eddb0 | 9171a2 | 649cc08 |

Each diagnostic references `base/src/l1_map/entry.rs` at line 64,
column 17. The indirect call uses slot `0x64df770`, relocated to
`0x1680bd0`. The local Rust witness has its own file at 52:63. The
comparison explicitly binds the local message, location and expect
symbol to the nearest caller's corresponding diagnostic records. It
does not reproduce the original source coordinates from the compiler.

For these six `or_default` methods the search gives a single pair of
destinations. Each entire placed function equals the #115 FDE bytes.

| Entry | Tree | Queue | Equal bytes before placement | After |
| --- | --- | --- | ---: | ---: |
| 2421970 | 26d51e0 | 24be8f0 | 323 | 340 |
| 2422b70 | 26d51e0 | 24be8f0 | 323 | 340 |
| 2423900 | 26d95b0 | 24baa70 | 199 | 216 |
| 4da5440 | 51ec860 | 57ed290 | 198 | 216 |
| 4da66e0 | 51ed860 | 57e9490 | 322 | 340 |
| 4da7750 | 51ee900 | 57ec0a0 | 274 | 292 |

Only these six prior rows move to unmasked comparison (1,639 to
1,744 equal bytes). Both 340-byte callers in the first two rows share
the same pair. All earlier source and relocation references remain
in `prior_candidate`.

## Compiler experiment

The first ThinLTO build put the map and queue operations in one
crate using the historical layout carriers. The [first trial](first-trial.txt)
found no joint match. The two queue examples have 253 and 295 bytes
against 254 and 296. The target calls through a RIP-relative slot where
the compiler emitted a direct call to grow. The diagnostic diff lists
the target first and the compiler second. It abbreviates numeric
branch destinations as ADDR and omits RIP displacements. That display
is only used to explain the failure.

[rebuild.py](rebuild.py) puts the 59 historical pairs of key and value
carriers in one Rust library with the [active map](../../../src/node115-base/src/l1_map.rs).
Retaining `VecDeque::push_back` in that library keeps growth external
in the compiled consumers. It gives the queue helpers a GOTPCREL
operand at +43 in both examples. The probe uses the same crate names,
carrier types and allocator in two builds with Rust 1.95.0, PIC, opt-level
3 and overflow checks off. One codegen unit without LTO preserves the
Wave 5 method bodies. Sixteen units with ThinLTO on the active map supply
the helper bodies. The compiler's two symbol references for a single
method select the two helpers together. Layout carriers are hypotheses.
This split build does not recover the original application types, crate
graph, optimization profile or whole linked image.

## Comparison and exclusions

1. Group dispatch symbols by the previously recorded compiler body hash
   and method name, keeping aliases. Match each referenced helper to
   same-size .text FDEs within 65,536 bytes of the corresponding sibling
   call target. Exclude every input caller. Compare all bytes outside
   that helper's own four-byte PC32, PLT32 or GOTPCREL relocations.
2. Form the union of address pairs for those source aliases before
   comparing the caller. Place each of the five object fields using
   `destination - 4 - field_va`. An exact match must account for every
   caller byte. Shifting each destination by eight separately breaks
   raw equality in all 340 controls while passing the old masks.
3. For 62 other callers (47 Wave 5 and 15 Wave 20), 2,061 candidate pairs
   include one exact solution per caller. Those 17,459 bytes are in
   `finite-code.bin` only. Their earlier unplaced comparisons had 16,340
   equal bytes. The selection used target bytes, so none receive new raw
   credit. Of the 39 excluded methods, 36 have no candidate pair.
   One prediction fails at `0x3f154c0` and all 16 choices fail at each of
   `0x3f195e0` and `0x3f19760`. The radius is a search bound. Uniqueness
   here is local to these compiler inputs and that bound.
4. The 68 solutions call 134 distinct Rust alloc helpers (67 tree and
   67 queue). The comparison finds 36,454 equal bytes of 40,139 with
   3,920 bytes subject to relocation masks. Of those functions, 86 already
   have entries in the registry. Only 48 new dependency windows are
   added (14 tree and 34 queue, 13,725 equal bytes of 15,300 with 1,708
   bytes masked). No helper counts as first-party code. For each helper
   the replay also rejects a flipped first byte and a one-byte shift.
5. Check FDE extents and CFI programs for callers and callees allowing
   zero tail padding. The raw frame records preserve the CIE backpointer,
   initial PC and LSDA pointer. Compare the CIE bytes, resolving the
   relocated personality slot to `0x5cad7b0` where applicable. Compare
   all 50 compiler exception tables directly at the target addresses.
   Helper call and data destinations behind masks remain open.

## Offline replay

From the repository root with the authenticated node artifact, the
locked allocator dependencies, Rust 1.95.0 and Python with Capstone:

```sh
p=research/work-items/RE-001-node115-l1map-pairs
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/l1-pairs/replay
python3 -B -m pytest -q tests/test_first_party_byte_census_115.py
```

[Replay output](replay.txt) and [comparison](linked-comparison.json)
retain the compiler version, input digests, per-symbol choices, operands,
unwind records, rejected trials and wrong-binding differences. `entries`
index the original compiler methods in `unlinked.bin` and either
`linked-code.bin` or `finite-code.bin` by trial count. `records` index
the separate compiler bodies in `helpers.bin`. Compiler-only LLVM unit
suffixes are removed from local helper references. Repeat builds allow
a bijection of Rust hash suffixes and object-local CIE backpointers
after validating the actual CIE. All four code files must reproduce
exactly. No captured code is executed. Foundation identity remains open.
