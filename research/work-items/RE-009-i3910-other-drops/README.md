# RE-009 #3910 · Thirty Storage dependency placements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All work was static. No captured or diagnostic binary ran.

These are the 30 existing Storage dependency intervals listed below.
The prior comparison had 7,913 of 8,346 bytes equal and 165 remaining
four-byte fields. Replacing every original field yields **8,346 of 8,346
raw-equal bytes with zero masks**. This removes 660 masked bytes, gains
433 raw-equal bytes, and adds no interval or denominator. Some earlier
masks covered bytes already equal, including the entire 23-byte row at
`0x16a22c0`. No first-party code or metadata is registered here.

## Inputs and replay

[inputs.json](inputs.json) records the original compiler slices, SHA-256s
and all 221 field offsets, widths, kinds and addends. The source images
have 7,516 raw bytes equal and every one of the 7,462 non-field bytes
equal. Rows 28–29 use independent linked Rust probes whose old operand
values are cleared, as are all other fields. Most sources are pre-link.
For copied rows the replay follows the underlying Rust build instead of
placing from a previously registered twin. The three 370-byte collectors
use the same original `bodies.bin` slice starting at 402, and the display
thunk uses offset 112 of that file. [baseline.json](baseline.json)
contains only the previous source descriptions and remaining masks.

The [Rust probe](probe.rs) uses the existing
[allocator shim](../RE-009-i3910-storage-dec24-shell-files/harness/jem_shim.rs).
The one-job Linux build used rustc 1.95.0, LLVM 22.1.2, overflow checks,
ThinLTO, and 16 or one codegen units. Two builds reproduced
[fresh.json](fresh.json) and [fresh_frames.json](fresh_frames.json)
byte-for-byte. [build.log](build.log) records tool versions and digests.
[capture.py](capture.py) and [capture_frames.py](capture_frames.py) select
machine code, RELA fields, source locations, STT_FUNC and unwind records
from the saved Rust objects. Type names in the probe describe layout and
format hypotheses. Where several monomorphizations share one body, a
representative symbol in the inputs identifies the template only.

Run from the repository root with the authenticated artifact in place.
The optional build requires Linux x86-64, rustc 1.95.0 through rustup,
a GNU linker driver with LLD and pyelftools 0.33. Replay uses Python
and Capstone 5. It compares the complete saved outputs by default.
Use `--write` only to regenerate the binary and comparison file.

```sh
d=research/work-items/RE-009-i3910-other-drops
bash "$d/rebuild.sh"
python3 -B "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[replay.py](replay.py) authenticates the node and checks all full FDE
extents. It replaces every byte of all 30 bodies together, once with
`0x55` and again with `0xaa`. It requires identical bindings, output bytes,
witnesses and alternatives under both fills. It does not use the target
digest of any held function to choose an address. Earlier registry labels
and evidence include destination annotations. These labels are excluded
from prediction. This is a reproducible static reconstruction after
inspection of the prior work, with two rejected original hypotheses
preserved. The initial inspection precludes a prospective blind-test claim.

Each compiler field encodes the PC-relative displacement from the end of
the four bytes. Type 9 selects a GOT slot, type 4 selects code or a PLT
stub, and type 2 selects local data. Addends are −4 except the linked
BufWriter section reference at +0xd6 with addend 3428. Its selected
WriteZero item gives the effective data address. The section symbol base
is that address minus 3432. No link relaxation or final normalization is
applied. Only after predictions have been frozen does the script compare
against the held code, check historical layouts, recheck the
[disjoint runtime anchors](anchors.json), and examine unwind metadata.

## Results

Indices correspond to the input and result arrays. Source and prior
columns count equal bytes before this placement. The Fields column counts prior
four-byte masks. The final column gives both the length and raw match.

| Index | Start | Role | Source | Prior | Fields | Final |
| ---: | --- | --- | ---: | ---: | ---: | ---: |
| 0 | `0x5165970` | DB map | 326 | 350 | 6 | 370 |
| 1 | `0x2ab6390` | Range task cell | 220 | 240 | 7 | 266 |
| 2 | `0x2ab3c40` | Point stage | 212 | 228 | 2 | 236 |
| 3 | `0x2ab3bf0` | Range core stage | 68 | 72 | 2 | 80 |
| 4 | `0x2ab3a40` | Range stage | 68 | 72 | 2 | 80 |
| 5 | `0x2a99020` | Range poll vector | 182 | 198 | 2 | 206 |
| 6 | `0x2aa2690` | Range worker result | 283 | 299 | 2 | 307 |
| 7 | `0x4763840` | Singleton drop | 63 | 63 | 4 | 79 |
| 8 | `0x231fef0` | Byte vector concat | 356 | 384 | 2 | 392 |
| 9 | `0x16941e0` | Property map | 369 | 401 | 7 | 421 |
| 10 | `0x24d2dd0` | Deque shrink | 301 | 323 | 1 | 327 |
| 11 | `0x28262a0` | Pair iterator | 170 | 186 | 2 | 194 |
| 12 | `0x2304b90` | Projected guard | 170 | 186 | 2 | 190 |
| 13 | `0x22fc9b0` | Reader table | 42 | 46 | 1 | 50 |
| 14 | `0x25f8690` | Validator set | 534 | 562 | 14 | 585 |
| 15 | `0x25f88e0` | Book-order set | 530 | 558 | 14 | 585 |
| 16 | `0x25f8d80` | Request stage set | 533 | 561 | 14 | 585 |
| 17 | `0x50ee060` | Book-order set | 537 | 565 | 14 | 585 |
| 18 | `0x5162610` | EVM directory map | 326 | 353 | 12 | 370 |
| 19 | `0x5431bd0` | Book-order formatter | 169 | 177 | 3 | 181 |
| 20 | `0x3da4d20` | System transactions | 387 | 415 | 11 | 431 |
| 21 | `0x16a22c0` | Display thunk | 19 | 23 | 1 | 23 |
| 22 | `0x22f96c0` | Optional block options | 27 | 27 | 1 | 31 |
| 23 | `0x23b0180` | EVM directory map | 325 | 325 | 12 | 370 |
| 24 | `0x2a92d10` | Optional block options | 27 | 27 | 1 | 31 |
| 25 | `0x2c81cb0` | Optional block options | 27 | 27 | 1 | 31 |
| 26 | `0x2702d20` | Snapshot fold | 385 | 385 | 5 | 403 |
| 27 | `0x35bfa90` | Slot tree search | 386 | 386 | 1 | 389 |
| 28 | `0x141ad30` | Writer constructor | 102 | 102 | 4 | 116 |
| 29 | `0x141adb0` | Writer cold path | 372 | 372 | 15 | 432 |
| | | **Total** | **7,516** | **7,913** | **165** | **8,346** |

[comparison.json](comparison.json) preserves the original, prior and
final comparison offsets, the placement of every field, the outside
edge sites, alternatives and unwind checks. `records[].source_offset`
indexes [placed.bin](placed.bin), SHA-256
`f0da25c25f8cf053179da6dfac8c5cc662e558ad0d365f9d85973a759e1c072c`.
[offline.log](offline.log) records the independent replay.

## How the destinations were selected

- Runtime helpers use unique relative GOT slots for disjoint registered
  callee addresses. Dynamic symbols identify memcpy, memmove, memcmp and
  the PLT stub for unwinding. The 79-, 50-, 23- and 31-byte families have
  30, 7, 17 and 7 whole-FDE peers respectively. Each family agrees on
  every destination. Shared machine code alone cannot establish its
  concrete generic types or sole component owner.
- The two task tables at `0x64494c0` and `0x6449510` distinguish range and
  point polling and output cleanup. Outside stage `0x2b316b0` and point
  cell `0x2ab7290` identify the reader, scheduler, trailer and result
  edges. The range cell's compiler symbol selects the adjacent core-stage
  section, whose reader and result cleanup order differs from the saved
  stage. Three disjoint routines call the same 555-byte row drop. The
  projection at `0x231bc30` and its companion distinguish the 0x3e8 pair
  stride from 0x3e0 projected elements. Snapshot mapping at `0x22b6070`
  calls row 26 and repeats the same iterator cleanup on two paths.
- The [hub templates](../RE-009-i3910-hub-link/compiler.json) qualify four
  bulk and eleven vector functions. Their Arc slots separate DB from
  directory payloads. Four 298-byte sorters reach those vector cleanups.
  The two outside collector families at `0x5168300` and `0x38b3ad0` account
  for a two-directory array sorter and a different DB sorter. The other
  slot of each class is the hypothesis for the held specialization.
  Both EVM callers pass tag 2 and both option builders test niche 3.
  Within the correct class this link's nearest builder, vector, bulk and
  insertion copy are selected. Locality is a link-specific assumption.
- For the property map the
  [RocksDB compiler records](../RE-009-i3910-props-link/objects.json)
  preserve the outer collector's section graph. The adjacent inner
  collector and its calls constrain the 233-byte builder, 178-byte
  insertion, 335-byte sorter and 86-byte cleanup by section order. The
  builder's fold reaches that same inner collector. Five disjoint concat
  paths agree on reserve and the overflow source location in
  `core/src/iter/traits/accum.rs`, line 204 column 1. The fresh 406-byte
  concat differs in size from the 392-byte registered source and supplies
  location evidence only.
- The 327-byte VecDeque source and fresh shrink probe match before
  placement. The guard template identifies 43 candidates. One has no
  outside direct branch or RIP-relative LEA. The same exclusion test
  distinguishes one unused WriteZero descriptor among ten containing
  “failed to write the buffered data” and kind 23. The scan covers E8/E9
  and ordinary 48/4c RIP LEAs in the surviving text. It can include
  non-instruction matches and misses indirect uses. The neighboring
  writer drop supplies the update, index, guard and source-location
  references. For row 20 a 279-byte cleanup selected the local 637-,
  220- and 57-byte helpers. The 220-byte entry also calls the 57-byte one.
- Three disjoint DebugSet bodies agree on punctuation and PadAdapter.
  Log argument paths for `affected_validators` and `request_reasons`
  identify rows 14 and 16. Two `book_order_keys` fields point through
  24-byte, alignment-8 vtables to the two UserState set formatters.
  The first calls row 15. The second is row 19, paired with the sole
  remaining entry without outside callers, row 17. Matching navigation
  locations and the 20-, 8- and 1-byte key layouts select the iterators.
  Validator syntax, BookOrderKey text and six consensus stage names
  distinguish the element formatters. This is evidence of consensus
  and UserState usage. The historical Storage attribution remains an
  accounting question and these generic copies do not establish new
  first-party Storage ownership.

## Controls and limits

Flipping one bit in each of 221 placed fields fails raw comparison. One
unmasked mutation per body fails the original qualified comparison.
Seven alternative assignments fail, including the original two-directory
sorter at row 18 (+0x139) and the other system drop's four local helpers
at row 20 (+0x65, +0x125, +0x14e and +0x190). The other alternatives swap
a tagged pair drop, an already referenced guard or WriteZero record, a
sorter's cleanup, or the other book-order formatter neighborhood.

Fresh compiler unwind comparisons cover six windows. The five set
formatting bodies agree on range, CIE, CFA program, personality and
exception metadata. Shrink agrees except for four final DW_CFA_nop
padding bytes. The file records all 30 target FDEs and any available
same-template peer checks separately. Peer agreement cannot replace a
compiler unwind comparison. The 534-byte helper iterator qualifies
against the fresh object. The 470- and 471-byte iterators each differ in
18 non-field bytes involving RCX/R8 allocation, retained in the log of
inference. The fresh 47-byte stage formatter uses a different switch
table representation. No helper, vtable, constant, data or unwind bytes
receive additional credit. This establishes only the listed static
text placements, without whole-link or execution equivalence.
