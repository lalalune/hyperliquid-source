# RE-002 · JSON parser error positions and memchr dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [locked probe](probe/Cargo.lock) builds unmodified serde_json
1.0.152 with raw_value and memchr 2.8.2, overflow checks and
release optimization. The [raw parser probe](../RE-002-node115-json-raw-parser-link/)
is the control with memchr 2.8.4. Their manifests and sources match.
Only the memchr version and checksum change in the locks. The
[ordered Value probe](../RE-002-node115-json-ordered-value-link/)
provides independent ThinLTO witnesses. Existing crate and Rust
licenses apply.

Nine functions add 797 bytes. The existing 52-byte invalid_type
entry gains its last nine bytes. The [source sections](source-code.bin)
and [linked output](linked-code.bin) cover all ten complete FDEs
without masks.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c4f7a0 | Value::invalid_type | 43 | 52 | 3 |
| 0x5c50df0 | Deserializer::peek_error | 84 | 102 | 7 |
| 0x5c52670 | Deserializer::error | 58 | 71 | 5 |
| 0x5c56600 | read::error | 69 | 82 | 5 |
| 0x5c56660 | read::error | 66 | 79 | 5 |
| 0x5c566b0 | read::error | 57 | 70 | 5 |
| 0x5c56700 | read::error | 69 | 82 | 5 |
| 0x5c56760 | read::error | 68 | 81 | 5 |
| 0x5c56920 | SliceRead::position_of_index | 154 | 184 | 10 |
| 0x5c56b30 | Read::peek_position | 36 | 46 | 3 |
| Total | | 704 | 849 | 53 |

## Address evidence

The [comparison](linked-comparison.json) excludes all measured code
from address selection. Eighteen disjoint compiler witnesses plus the
previously linked [visitor](../RE-002-node115-json-serde-format-link/)
receive no credit. Independent parse_decimal calls and the aligned
callers bracket the Deserializer methods. The read::error addresses
come from the parse_str, ignore_str and parse_unicode_escape callers,
followed by the two remaining adjacent FDEs ending at skip_to_escape.
Position helpers lie between separately matched skip and parse
functions. The two 242-byte ErrorCode drops each have six matches.
The Value deserialize caller and the read helper order identify the
two used here. StrRead and SliceRead have identical peek_position
sections and fields. The concrete alias remains unresolved.

Each 87-byte memchr detector admits the same two candidates. Both
the SSE2 and AVX2 destinations distinguish reverse search at
0x47562d0 from count at 0x4756570. Each compiler dispatch object
points to its detector through an absolute relocation. Target
RELATIVE records identify the storage and GOT slots. Five read.rs
Locations match by path suffix, line and column, including the two
distinct uses on line 427. The visitor vtable follows from its
only RELATIVE code pointer. All 24 GOTPCREL, 22 PLT32 and 7 PC32
fields are assigned before byte comparison.

## Controls and limits

The memchr 2.8.4 build retains the 52-byte compiler method, produces
two 207-byte Deserializer methods, five 206–220 byte read::error
methods and a 158-byte peek_position. It has no standalone
position_of_index in the reader unit. This distinguishes these
builds without establishing a unique upstream version.

All 53 bindings displaced by eight failed with 54 differing bytes.
All 293 alternatives failed with 661 differing bytes. Each shifted
window failed, and each of 849 single-byte source perturbations failed
or invalidated its relocation. The seven LSDA comparisons cover
200 bytes. The original graph, full exception behavior, runtime CPU
selection and complete data layout remain open.

## Offline replay

Use Rust 1.95.0, Python 3.14 and Capstone 5.0.7 with all three
Cargo locks cached. Run from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-json-read-positions-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/release/deps" \
  --ordered "$out/aux/x86_64-unknown-linux-gnu/release/deps" \
  --control "$out/control/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two clean build roots. Neither
the captured binary nor a generated probe was executed.
