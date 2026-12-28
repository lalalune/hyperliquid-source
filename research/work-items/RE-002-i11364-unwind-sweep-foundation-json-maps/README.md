# RE-001 #3906 and RE-002 #11364 · JSON map readers and vault construction

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 68c929d65f0. This packet asks whether the JSON object
readers reproduce the complete exception records and whether the two
vault formats construct the same rows. All addresses are ELF virtual
addresses. Names and type assignments come from the Rust models.

## Four new Foundation unwind comparisons

| Reader | Caller and call site | Body | Parsed LSDA | Fields |
| --- | --- | ---: | ---: | ---: |
| Margin table 0x27969d0 | 0x2d69620 at 0x2d69855 | 628 | 49 | 16 |
| User delegations 0x279d230 | 0x2d99a30 at 0x2d99c65 | 1,002 | 73 | 23 |
| Token ID 0x27abfe0 | 0x2d89070 at 0x2d892b9 | 655 | 39 | 14 |
| Vault user states 0x372b480 | 0x3c77a10 at 0x3c77c42 | 668 | 17 | 10 |

Each length in bytes covers a complete Rust function and the corresponding
node FDE range. All four already had code comparisons. The nine additional
symbols below support the caller analysis. They add no Foundation inventory
entries. No new code windows or milestone completions are claimed.

The [earlier vault build](../RE-001-foundation-epoch-vault-3725250/)
gave line 597 column 9 in the value seed. With the repository's vendored
serde_json 1.0.152 and a source prefix remap, the compiler now emits the
node's line 570 column 9. Locations 0x64229e8, 0x647dd08 and 0x6484240
resolve to the same read.rs path at 0x4365e0. Replay checks the 24-byte
location objects, dynamic pointers and path bytes. Both copies of
`duplicate key` match at 0x5f7454 and 0x79dce8. These observations cannot
identify the original dependency version uniquely.

## How the vault readers agree

The JSON reader calls the key decoder at 0x421a240 and the value seed at
0x3f49400. It computes nine times the row index at +0x4c and scales by
eight in the store at +0x50. The MessagePack reader at 0x596c600 does the
same at +0xa8 and +0xac. Their growth calls at +0x1a1 and +0x328 use
slot 0x64e66c8. The margin reader uses 0x64e6698. Both slots resolve to
0x43bc2f0, a 100-byte match for the margin model's RawVec growth routine.
That routine doubles capacity with a minimum of four and passes alignment
eight and a 72-byte stride to 0x43bd550. Shared machine code alone does
not establish the source type.

The calls at 0x372b65e and 0x596c960 reach 0x3cbf2b0 and 0x4dbdc20.
Both 450-byte constructors have the same unwind record including 26 LSDA
bytes. Their only differing destinations are the three direct calls below.
Each row uses a single compiled Rust specialization at two node addresses.

| Constructor field | Inferred operation | JSON | MessagePack | Body bytes per copy |
| --- | --- | --- | --- | ---: |
| +0xdc | BTreeMap from iterator | 0x3887f40 | 0x515d960 | 403 |
| +0x111 | VecDeque shrink | 0x456c970 | 0x58061c0 | 362 |
| +0x169 | Insertion sort | 0x436edb0 | 0x53ecf30 | 345 |

The two insertion sort symbols in the object alias one body. The tree
builder and constructor use distinct aliases. Both constructors bypass
sorting below two rows, use insertion sort through 20 and take the shared
indirect call through 0x64e8240 from 21. At +0x49 through +0x76 they
compare 16 and four bytes of adjacent keys, advancing 72 bytes per pair.
After the duplicate scan, +0xaf branches to the ring path through 64 rows.
Larger collections take the tree path. These interpretations follow the
comparisons and control flow in [replay.py](replay.py).

## Limits and negative results

* The JSON model's own constructor is 456 bytes. Its frame range, call
  frame instructions and LSDA differ. [Placements](placements.json)
  list six vector moves that use one more byte each. The diagnostic
  compares internal jumps by instruction index and checks call forms.
  It earns no match. The two 450-byte bodies are compared to each other.
* The [MessagePack control](../RE-002-i11364-unwind-sweep-foundation-map-visitors/)
  still differs at offsets 203, 221, 457 and 475 after placement. Stack
  slots 21 and 22 exchange positions. Replay retains every difference
  and excludes that reader from [results.tsv](results.tsv).
* The [plan](plan.tsv) gives 14 selected direct caller sites and the
  observed destinations. This is a partial caller list. A matched call
  address does not prove all downstream implementations. In particular
  the tree and shrink copies call different secondary helpers. Full data,
  ownership, callee and whole-ELF comparisons remain open.

## Evidence

Change types: non-ui

Test results: The [offline run](offline.log) records Rust 1.95.0 with
LLVM 22.1.2, Capstone 5.0.7, compiler replay, saved-record replay and
12 tests on Linux x86-64. Run from the repository root.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-json-maps
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_json_map_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Compiler records](records.json) preserve unplaced
bodies, symbol aliases, RELA fields and addends, literals, FDE offsets
and the six unwind comparison fields. The builder uses the stream
dependency graph in a temporary directory and the existing vault,
margin, delegations and token probes. Replay applies 53 branch, 48 slot
and eight constant fields. It verifies the field offsets by instruction
decoding, checks dynamic bindings and compares all 5,679 placed bytes
without masks. It retains CFA padding and compares parsed LSDA bytes
under the existing unwind comparator. The evidence adds four inventory
verdicts to the 4,950 previous matches. 293 entries remain unassessed.

Runtime logs: [Offline replay and negative controls](offline.log).
No captured executable or probe was run. No UI, hardware or performance
change is involved.
