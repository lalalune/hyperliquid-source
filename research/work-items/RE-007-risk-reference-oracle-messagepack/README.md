# RE-007 #3916 · ReferenceOracle MessagePack dispatch at 0x1b258c0

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline f223bcdcf8. Can the visitor behind 0x1868330 also
account for the surrounding marker dispatch, map keys and cleanup?
One complete FDE qualifies as a vendored rmp-serde instantiation.
The rust-core cleanup uses the same source bytes as the JSON instance.
No additional credit for dispatch tables or other helpers. No gate requested.

## Reproduce

From the repository root with the pinned inputs on disk, on Linux x86-64,
run the following commands. [offline.log](offline.log) includes versions,
raw bodies, unwind records, dispatch data and the comparison results.

```sh
p=research/work-items/RE-007-risk-reference-oracle-messagepack
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/reference-oracle-messagepack.log
cmp "$p/offline.log" work/reference-oracle-messagepack.log
python3 -B "$p/register.py"
make verify catalogue-check
```

[run.sh](run.sh) uses the MIT [foundation harness](../RE-001-node115-foundation-bytes-visit-seq-cgu/harness/)
with the [SpotClearinghouse lock](../RE-007-risk-spot-clearinghouse-sequence/Cargo.lock)
and its allocator-api2 feature selection. Temporary files and the offline
Cargo dependency cache live under work/. Rust 1.95.0, x86_64-unknown-linux-gnu,
opt-level 3, checked overflow, 16 codegen units, ThinLTO, LLVM import limit 75.
The last linker is true. Only object files are inspected. No target execution.

## Observations

All intervals use ELF virtual addresses with exclusive ends. The caller
[0x1b2a7f0,0x1b2dc0a) calls this function at 0x1b2acaf and 0x1b2c0d4.
FDE 0x109f668 spans [0x1b258c0,0x1b27f5d). After saving registers the
function reserves 0x428 stack bytes. At +0xc0 and +0x268 it calls through
0x64e40f8 and 0x64e4100. RELATIVE entries select 0x3480ac0 and 0x341e7d0.
At +0x1019 it calls the [sequence visitor](../RE-007-risk-reference-oracle-bin/)
at 0x1868330. The descriptor at 0x641f360 points at 0x5cb9d6,
`struct ReferenceOracle with 4 elements`. The missing-field path references
ktm, utl and roc. The duplicate-field path also references pxdg at 0x459efc.

[entry.rs](entry.rs) retains rmp_serde::from_slice for ReferenceOracle,
invalid_length and two consuming tree iterators. Compiling the types in
the consumer gave a 9,883-byte candidate with direct numeric calls.
Using the type library as an external rlib produces both indirect any_num
calls and the 9,885-byte body. The source treats pxdg as defaultable.
This supports the field model and the build arrangement as a reconstruction.
The original crate graph and generic type identities remain uncertain.

## Placement and controls

The two builds agree on code, symbols, fields, helper bodies and frame.
[decoder.bin](decoder.bin) preserves the pre-link bytes. [records.json](records.json)
contains their hashes, the target body hash and every object relocation.
Across checkout roots only generated symbol IDs may change. Replay checks
the path and repeated use of each ID by first occurrence. It decodes
the three v0 back-references in each any_num symbol before comparing
them, since their offsets depend on the first crate ID length. No code or
displacement values are normalized for the raw count.

* 9,341/9,885 bytes agree raw. All 9,309 bytes outside 144 four-byte
  object fields agree. These comprise 60 PLT32, 52 PC32 and 32 GOTPCREL.
  [verify.py](verify.py) fixes the observed destinations and checks 50
  consistent symbol bases, including six table uses with nonstandard
  addends. S+A-P placement reproduces all 9,885 bytes.
* The five subtables at 0x56f7d8, 0x56fb5c, 0x56fba4, 0x56ff28 and
  0x56ff70 have 225, 18, 225, 18 and 5 entries. All 491 PC32 records
  name the reader text section and yield instruction boundaries relative
  to the appropriate subtable. Placement reproduces all 1,964 bytes of
  [0x56f7d8,0x56ff84). The CIE, personality, CFA program, LSDA at
  0x1b8654, 52 call-site rows, types and filters agree under the shared
  [frame comparison](../RE-007-risk-margin-bin/check.py).
* Every single-position low-bit flip in the text and placed tables,
  each independently incremented text addend and both one-byte shifts
  fail the corresponding check. These are static corruption controls.
  Runtime decoding and error handling were not exercised.

## Shared cleanup

At +0x1f66 and +0x23d7 the reader calls 0x18a7b40, spanning
[0x18a7b40,0x18a7d60). FDE 0x109332c, LSDA 0x1a9cb4 and seven
call-site rows agree with the same build's drop_in_place of ReferenceOracle.
The resulting 544 bytes are identical pre-link to the [JSON cleanup
body](../RE-007-risk-reference-oracle-json-drop/drop.bin). Registration
references that file directly. This adds a second target extent with
493 raw equal bytes, all 484 non-field bytes and all 544 after placement
of 15 RELAs. The landing pads reference 0x18a9250, 0x18aa6a0 and
0x18a7b10 in place of 0x1db6a80, 0x1db8050 and 0x1db5290. The iterator
calls to 0x2441210 and 0x24500a0 are unchanged. The former JSON
packet's iterator gaps remain. Both one-byte boundary shifts fail.

## Limits and next question

28/29 selected helper bodies qualify outside their own fields, including
the 711- and 705-byte numeric readers. At 0x2471a30 the 849-byte tree
drop has 14 residuals. The two moves of rbx into rdi and zero into eax
occur in opposite order at +0x43 and +0x1f4. No instruction reordering
is masked. The [separate container comparison](../RE-002-node115-hashbrown-residual-containers-link/)
already covers this address. Of 214 shared symbol uses from qualifying helpers, 210 agree
on placement. At offsets 0x1a3, 0x403, 0x7db and 0x7ed in 0x1b43630 the
cleanup resolves to 0x1889800 instead of the parent's 0x18a7b10. Both
43-byte bodies qualify and branch to 0x2471a30 and through 0x64df4a0.
The reason for the separate addresses remains open.

Seven GOT destinations, two dynamic imports, the Expected vtable header
and formatter slot, four decode.rs locations and the listed strings
are target-side checks. Full object data, vtable and transitive helper
placement, linker decisions and whole-ELF identity remain open.
Can the sibling at 0x323a950 be reproduced with the 1,842-byte sequence
visitor at 0x2fefc20 and its different cleanup schedule?
