# RE-007 #3916 · Question MessagePack placement on node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested source base f7af0efa5b74dcab057d07570eaa72276c5af13e.
Packet only. The verifier rebuilds the existing MIT crate, checks the previous
placement and predicts 19 outstanding fields. offline.log records the raw
object hex, ELF RELA fields (offset in hex, decimal kind, addend, symbol,
optional data and destination), selected disassembly and controls.
MANIFEST.sha256 covers those files and this report.

## Evidence

Replacement candidates for RE-007-i3916-risk-relocations-wave1 on the same
five registered FDEs. No additional covered extent. The sixth assigned row
0x3c055a0 already has 507/507 and is excluded.

| ELF VA | Serializer | Previous | Now | New fields |
|---|---|---:|---:|---:|
| 0x3c03730 | QuestionSpec borrowed | 427/449 | 449/449 | 6 |
| 0x3c03900 | QuestionSpec owned | 774/781 | 781/781 | 2 |
| 0x3c057a0 | TaggedName borrowed | 261/272 | 272/272 | 3 |
| 0x3c0bfe0 | Question borrowed | 478/507 | 501/507 | 6 |
| 0x3c0c360 | Question owned | 829/843 | 837/843 | 2 |

Raw equality rises from 2769 to 2840 of 2852 bytes. All 2836 bytes
outside the four remaining RELA fields agree. Four zero bytes inside them
already agree by coincidence. No masks on the first three rows.

## Observations and placement rules

* The node digest and actual .eh_frame_hdr lookup and .eh_frame initial
  location/range bind each FDE. Capstone decodes complete caller extents and
  checks internal direct jump boundaries. The verifier compares every original
  object byte outside earlier placed fields to wave1 placed.bin and rederives
  those fields from the prior destination records. Wave1 source_body_sha256
  names the placed bytes too, so using it as a fresh object digest failed.
* Thirteen PC32 references select data by the bytes of their own compiled
  symbol or section. JSON peers 0x3c0c1e0 and 0x3c03c10 independently give
  identical N D u o addresses from RIP-relative LEAs and EDX lengths.
  The former supplies so and 0x3c05360 supplies t n. These are local pool
  predictions, without a global uniqueness assumption.
* Three borrowed write_uint PLT32 references use the common destination
  of calls at 0x413e917 and 0x415e85d in disjoint pair serializers
  (RE-007-risk-question-pairs). The following calls at 0x413e933 and
  0x415e8ae connect these to the spec and question writers. The shared
  destination has a 626-byte FDE. The helper itself is still unmatched
  in this build family (1966 versus 626 in the pair packet).
* Two QuestionSpec collect_seq PLT32 predictions use exact Rust symbol
  equality to the Question.so call in the corresponding writer mode.
  Question.o selects a different symbol in each. The disjoint Question
  call sites give 0x4175b60 and 0x4138f30 for the shared symbols, each
  a 589-byte FDE (see RE-007-risk-set-rmp). No reverse inference into
  Question. Its offsets +0x164/+0x1a1 and +0x17b/+0x1b8 respectively
  retain the four original zero fields, each four bytes wide.
* Both relocation kinds predict S - 4 - P from the ELF addend and field
  VA. No operand from the field under test supplies S. The replay rejects
  a truncated two-byte so input in the JSON data decoder and tests a
  one-byte destination shift for every new field. No captured code runs.

## Interpretation and limits

The same local key pool explains both formats and the two writer modes
share the same field grouping. Source names, Cell and BTreeSet element
types remain hypotheses. In particular the tuple stand-in in this crate
does not establish wire element type. The Rust binary unit src/main.rs
uses serde 1.0.229 derive, rmp-serde 1.3.0, rmp 0.8.14 and tikv-jemallocator
0.6.0 with the existing locked path patches. tests/adversarial_115.rs
runs that binary and tests a separate wire model including truncation.
No claim of helper identity, complete CFG recovery, CFI equality, whole
ELF equivalence, runtime behavior or gate change. Independent anchors
for the four Question sequence calls remain open.

## Replay from repository root

Use Python with pyelftools 0.32 and Capstone 5.0.7. The script invokes
cargo +1.95.0 rustc offline and locked with two jobs and save-temps
(ThinLTO, 16 CGUs, opt-level 3, overflow checks). The existing unused
import warning goes to stderr.

```sh
p=research/work-items/RE-007-node115-part-risk-43-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/replay43
cmp "$p/offline.log" work/replay43
cargo +1.95.0 test --manifest-path src/node115-risk-question-rmp/Cargo.toml --target-dir "$PWD/work/r43" -j2 --offline --locked --release -q
```

Both integration tests passed. make doctor passed. make verify passed
artifact checks then failed on main in verify_packets.py with
`Packet file digest mismatch: ../../../tools/node115_lu_bintableinit_caller_6sites.py`.
This was present before the packet and persisted on the tested base.
The replay is isolated from that failure. No registry or gate edits.
