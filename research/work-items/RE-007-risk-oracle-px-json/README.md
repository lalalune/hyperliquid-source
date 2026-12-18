# RE-007 #3916 · How does OraclePx read JSON?

Risk, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `3990ac24b7`. One first-party derived reader, no gate change.
The reader was a confirmed type in RE-007-node115-risk-function-inventory.
The existing OraclePx writer in RE-007-node115-risk-state-codecs does not
specify the long JSON aliases or show how a missing timestamp is read.

## Evidence

The complete .eh_frame FDE [0x40be8a0,0x40bf268) has three direct callers
within one array reader at ELF VA 0x3fd3ce0, at 0x3fd3dc7, 0x3fd3e1b and
0x3fd3e6f. The visitor vtable at 0x6481380 selects the already registered
0x38dba00 formatter. Its independently compiled 25-byte body and the text
`struct OraclePx` agree outside relocations. Array and formatter add no
coverage here. The five-way length dispatch at 0x40beb9f uses the table at
0x7c0fac. The object form recognizes the following names.

| Key | Alias | Key or test VA | Alias VA | Value reader |
| --- | --- | --- | --- | --- |
| u | last_update_time | 0x7c1f6d | 0x4515e0 | 0x3fd2100 |
| p | px | 0x40bebe4 (immediate 0x70) | 0x7c406a | 0x3f0f350 |
| d | daily_px | 0x7c246d | 0x4595e0 | 0x3f0f350 |

After object input, 0x40bef3f tests p before d. At 0x40bef53..0x40bef6b
a missing u selects packed date 0xf6401a and zero time. The epoch
interpretation follows the state-codecs model. Unknown values call
0x3ef1b00 at 0x40bed7a. The duplicate paths use u/d/p at 0x40bf169,
0x40bf172 and 0x40bf17b. The list path calls the date reader at 0x40bea23
and price reader at 0x40bef27 and 0x40befb2. Length errors at 0x40bf077
and 0x40befdb report one and two elements. The expected text at the
pointer in 0x647d3e0 says `struct OraclePx with 3 elements`.

## Implementation and comparison

`probe.rs` adds a Deserialize derive to a scratch copy of the second
RE-002-node115-elf-json-struct-readers harness. The unchanged locked
dependencies include serde 1.0.229 and serde_json 1.0.154. An initial
Read<NonZeroValue> stand-in gave 2,229 equal bytes. Replacing both price
fields with the existing Rust quantity implementation from
`src/node115-risk-state-codecs/l/src/qty.rs` gives the same score and
exposes a separate price helper mismatch. The harness defaults on the
whole record and price support construction only. Only u has a serde
default. The harness Time parser accepts strings and returns epoch, so
the synthetic cases say nothing about timestamp parsing accuracy.

Two fresh ThinLTO builds agree on the complete STT_FUNC, RELA, data
model, price helper bytes and relative readelf CFI rows. One selected
function, 2,229/2,504 raw equal, 2,224/2,224 equal outside 70 four-byte
fields (30 PLT32, 25 PC32, 15 GOTPCREL, all addends -4). The unlinked body has 275 differing bytes. `bodies.bin` is the unlinked reader. `records.json` retains
object symbols, offsets, observed destinations, constants and CFI.
The inherited replay checks values behind references, including the jump
table, strings, vtable words, imports and five panic locations. It permits
the documented read.rs line change from 597 to 570, and ignores directory
and version prefixes. No such allowance applies to instruction bytes.

The 23 function roles including vtable entries are checked against the
second-area bindings of RE-002-node115-elf-json-struct-readers, the
OraclePx formatter and the shared nonzero reader used by LatestValue
(0x40a20d8 and 0x40a2172). Compiler-folded drop glue names describe
the build. They do not identify a source-level BucketLimits field here.
Each byte's low bit is flipped separately, including all operand bytes.
The comparator must reject the change or return different call edges.
It also rejects short, long and one-byte-shifted windows.

## Placing all 70 fields

`place.py` predicts the displacements without using the selected reader's
target operands. Starting with the compiler bytes, it writes S + A - P
at just the RELA offsets, using the slot address for GOT references.
Only then does it compare against the complete target body. The result
is **2,504/2,504 equal** with no mask after placement, SHA-256
`9730b463d847fdfc7dcf8b89f25563a6327eb9d8d37cd5f6587779972bcba19c`.
The existing foundation entry node115-p07-json2-40be8a0 retains the
unlinked comparison. Its 2,504 compiled bytes at offset 55925 and target
hash agree with our independent build. The registry classifies this
as a serde_json dependency. We claim no additional window or first-party
bytes. The extra result here is the placement of the 70 fields.

The placement rules were developed after inspecting the target. They
are checkable hypotheses about this build. The outside set comprises
the RE-002 struct-reader records starting in [0x3f00000,0x4200000).
Each witness must match its archived digest and be disjoint from this FDE.

* 59 fields have a unique outside destination for the same compiler role
  or constant description. Four price calls use the nonzero field reader
  from LatestValue. One jump table matches all five relative case offsets.
* The two long aliases use the closest pool of aligned literals of the
  same width in the outside readers. Alignment alone failed to distinguish
  daily_px from a prefix in daily_px_range. The two-byte px occurs directly
  after exactly one of the 55 outside length strings, the CWithdrawal
  description referenced by the reader at 0x3fe6960.
* Two length references select the closest matching pointer/size pair to
  outside length descriptors. The visitor uses the closest matching vtable
  with the registered formatter, with the same distance rule.

`placement.log` records predictions and controls. Shifting each placement
by eight separately fails all 70 comparisons. Picking the next closest
candidate for daily_px, either length reference or the formatter table
also fails. This does not recover the original link map.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33, GNU binutils 2.42 and the RE-002 reader tools. Use fresh
output directory names. The release harness only emits objects. Only
synthetic Rust tests execute. See `offline.log` for outputs and hashes.

```bash
p=research/work-items/RE-007-risk-oracle-px-json
sha256sum -c "$p/MANIFEST.sha256"
bash "$p/build.sh" work/ora10a
bash "$p/build.sh" work/ora10b
python3 -B "$p/check.py" work/ora10a work/ora10b
python3 -B "$p/place.py" | diff - "$p/placement.log"
objdump -d -Mintel --start-address=0x40be8a0 --stop-address=0x40bf268 artifacts/node/115/hl-node
```

Append `--write` to the Python command to regenerate the archived bodies
and report. Check the shared compiler bytes with

```sh
cmp -n 2504 -i 0:55925 "$p/bodies.bin" research/work-items/RE-001-node115-foundation-p07-json-second-band/bodies.bin
```

## Remaining gaps

The price model's StrRead instance in `price.bin` is 1,549 bytes versus
1,638 at 0x3f0f350. No aligned comparison or credit for that body. Its
input conversion and error visitors remain open. The inferred model
size is 32 bytes. Rust source types, helper identity, global link layout,
full data, vtables, LSDA, whole-ELF and behavior equivalence remain open.
Next compare the sequence visitor at 0x3f0f4ab and the price error arms
with a rebuild that shares the private visitor between quantity types.
