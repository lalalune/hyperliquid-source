# RE-005 #3912 · Pretty JSON trailingStop at 0x46d4190

Component `action-wire`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static comparison
of one tagged struct serializer. Can Rust reproduce the opening quote
capacity check and the final optional price without shifted ELF fields?

## Result

One complete FDE matches compiled Rust outside 61 compiler-emitted fields.
Independent placement using other node functions agrees at all 2,667 bytes.
This is a replacement candidate for `node115-aw-pretty-trailing-stop-46d4190`.
No extra interval, helper credit or progress gate is requested.

| Build | Length | Raw equal | Equal outside ELF fields |
| --- | ---: | ---: | ---: |
| [Previous candidate](../RE-005-node115-m-action-wire-a/comparison.json) | 2,667 | 1,534 | 25 fields shifted, no normalization |
| [Ordinary ThinLTO](pre.bin) using the new source | 2,687 | unequal extent | unequal extent |
| [New compiler object](object.bin) | 2,667 | 2,432 | 2,423 / 2,423 |
| Locally linked probe | 2,667 | 2,436 | 2,423 / 2,423 |
| [Predicted placement](placed.bin) | 2,667 | 2,667 | no masks |

[comparison.json](comparison.json) retains both compiler relocation tables,
local linked bytes, all observations, raw difference offsets, the original
registration, destinations and helper comparisons. The earlier 2,670-byte
[price adapter](../RE-005-i3912-pretty-trailing-stop/README.md) and the
2,667-byte mismatch remain untouched.

## Evidence

All addresses are ELF virtual addresses. The caller at 0x36b1558 in
0x36aef70 passes the payload at +8 and slices Action, TrailingStopOrder,
type and trailingStop. The .text FDE 0xef5cd4 covers the range
[0x46d4190, 0x46d4bfb), file offsets 0x46d3190 through 0x46d3bfa.
The linked STT_FUNC, full decoder and call site agree. All 634 instructions
decode and all 83 local jumps reach corresponding instruction starts.
CIE bytes, FDE length, range and CFI program agree after excluding the
CIE pointer and initial PC. Neither FDE has an LSDA.

Offsets here are decimal. The six-field struct begins at call +40.
At +834 a zero tag takes the inline pct arm. The other arm forwards two
words from +0x10 and +0x18 to the px writer and branches on its result.
The opening quote of pct needs capacity in rsi at +1080, compared with
length in r12. On the full-buffer edge those values coincide and +2294
calls reserve without first moving r12. Two spills reload at +1135 and
+1140 after escaping the key. The final activation test at +1548 uses
signed overflow of zero minus the word at +0x38. Only the sign-bit-only
word takes the null store at +1583. The other arm escapes a string.
The writer load now follows the price test on both paths.

## Implementation and placement

[driver.rs](driver.rs) combines the MIT repr(u8) payload model from
RE-005-node115-m-action-wire-a and the borrowed Price adapter from
RE-005-i3912-pretty-trailing-stop. The local serializer profile keeps
the ordinary indent loop even for an empty indent. The compiler can
then combine the zero-length path with the full-buffer test.
[link.sh](link.sh) preserves the normal link, then builds both driver
codegen units again from their complete unmodified post-ThinLTO bitcode.
The stock LLVM pipeline uses dead store elimination, CFG simplification
with common instruction sinking and instruction combining, then llc
with PIC and ELF relaxation disabled as in the rustc object. These passes
remove a duplicate length store and combine the capacity loads. No
function filtering, assembly input, code patch or target code enters
compilation. The profile is a reproducible experiment. It does not
identify the original Rust types, private Serde changes or compiler flags.

[witness.py](witness.py) denies reads of the held-out writer and removes
it from the FDE search during prediction. Earlier analysis informed
the witness selection. The rebuild derives roles from object symbols
and the probe's own linked literals and diagnostic data. Disjoint writer
operands at 0x46d3550, 0x46d3da0, 0x471b130, 0x46dae30, 0x46d84e0 and
0x46d1dd0 predict addresses. The struct name immediately follows the
MessagePack sibling's RetracementWire in the same literal pool.
Of ten 977-byte FDEs, two match the archived generic variant object
outside its own relocations. Only 0x4598b80 has all 17 independently
predicted targets. That helper remains a dependency.

[compare.py](compare.py) uses 13 PC32, 41 PLT32 and seven GOTPCREL fields,
each four bytes, initially zero with addend -4. It computes S + A - P
at each field before comparing the placed body to the node. All 25
distinct destinations agree. Three memcpy operands resolve to GLOB_DAT
slot 0x64df508, including loads before register calls at +1032 and +1384.
All ten strings agree. Three diagnostic locations correspond by role,
but paths and coordinates differ. Node coordinates are 664:42, 2022:9
and 2032:9, probe coordinates 685:42, 2063:21 and 2048:9.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, matching llvm-tools-preview
22.1.2, GCC 13.3.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32.
Run from the repository root with fresh output directories. The two
builds share only the locked Cargo dependency cache. The driver,
specialized serde 1.0.229 and serde_json 1.0.154, ordinary link and
LLVM link are built independently in each directory.

```sh
p=research/work-items/RE-005-i3912-trailing-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR="$PWD/work/trailing-a/deps"
bash "$p/build.sh" work/trailing-b
bash "$p/build.sh" work/trailing-c
python3 -B "$p/compare.py" --builds work/trailing-b work/trailing-c
python3 -B "$p/compare.py"
python3 -B tests/test_action_wire_trailing_json_115.py -v
```

The build uses the RE-010-i3912-action-serializers-rmp0814 harness lock
and the earlier pretty-force-epoch and pretty-trailing-stop profiles in
temporary copies. The first clean Cargo build populated the cache but
rustc inferred a direct linker for link.sh. Passing the GCC linker flavor
explicitly corrected that invocation. [offline.log](offline.log) records
both resulting builds and the checks. Only synthetic Rust tests ran,
including 11,160 outputs per build with both retracements, optional prices,
empty and escaped strings, three indentation styles, four asset and
boolean cases and every initial capacity through output length plus one.
These tests do not execute the captured node. The comparator rejects
mutations of all fixed bytes, all displacement bytes, individually shifted
or omitted fields, truncation, extension and the ordinary build.

Use --write with --builds to regenerate the report and blobs. The two
reports must agree exactly. Comparison against the stored report ignores
Rust metadata salts only in symbol names. The [helper replay](../RE-005-i3912-trailing-helpers/README.md)
emits the replacement from the unlinked compiler object and its 61 genuine
relocations, preserving the previous candidate. Placement remains diagnostic.

## Limits

Four of eleven distinct function destinations match this build outside
their own relocation fields. The 552-byte escaping helper has 13 differing
fixed bytes. Struct start, key, digits, variant, reserve and end differ
in extent. The prediction uses existing independent evidence for the
977-byte variant. Nested relocations, exception data, malformed tags,
full action dispatch and whole-ELF identity remain open. Next compare
the escaping helper's first two blocks under the two LLVM profiles.
