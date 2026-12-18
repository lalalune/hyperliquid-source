# RE-005 #3912 · UserOutcomeAction JSON visitor

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8294511e1f. Does the buffered JSON enum visitor from the
unit-layout investigation reproduce the entire remaining FDE?

## Evidence

FDE 0x123a1c8 covers 0x3b4d880..0x3b50a35, end exclusive. The direct
call at 0x3b5e51b is inside 0x3b5e360..0x3b5e6a3. The typed Rust
visit_enum instance, four struct-variant expectation strings and
serde_json error calls identify this instance. The recorded sequence
lengths are two for SplitOutcome, MergeOutcome and MergeQuestion and
three for NegateOutcome. The field strings are outcome, question and
amount. The body has seven missing-field and four duplicate-field
format references. Both sets lead to the 11 custom error calls to
0x46f32c0. This is a static attribution from the compiled witness.

The 12,725-byte object agrees in 11,818 raw bytes and all 11,701
bytes outside 256 four-byte ELF fields. There are 117 PLT32, 47
GOTPCREL and 92 PC32 fields. The mask uses only the object's relocation
offsets. CFI and the 592-byte LSDA agree. comparison.json records
the raw differences and individual symbol edges. bodies.bin contains
only compiler output. No raw identity or gate change.

The nine dispatch tables occupy 0x7ad868..0x7ad9d4. Their 91 entries
are checked against the object, stopping at each next table rather
than counting a shared section suffix repeatedly. The two 4-entry
tables at 0x7ad8a4 and 0x7ad8b4 resolve to the same four code offsets.
The dispatch at 0x7ad8c4 resolves to +452, +3330, +1781 and +3117.
All 31 byte references, 14 string slices and 27 other data references
are checked. Seven vtables resolve to four Expected::fmt bodies.
The 25-byte methods at 0x3b5f040 and 0x3b5efb0 refer to variant and
field identifier text respectively. The other methods are 0x5c4f180
and 0x5c4ef80. Each matches outside relocations. All four references
to the location at 0x6473fa0 agree on serde/src/private/de.rs line
1716 column 31 and the full remapped 61-byte path.

Of 175 symbol references including 11 Display formatter pointers,
134 have a same-size helper matching outside relocations. Ten newtype
calls to 0x3a9d1f0 have 255 compiled bytes vs 208 in the target and
four to 0x3a9c8b0 have 270 vs 344. The remaining 27 sites refer to
0x635de30, 0x3b676e0, 0x3b67470 and 0x63f0a50 with no unique
comparison here. Helper data and further callees are open. No helper,
caller, sibling MessagePack visitor or alias is registered.

## Reconstruction and controls

Use the locked RE-010-alt-action-deserializers dependencies and the
RE-005-i3912-decoders-unit-layouts maps consumer, retaining just the
JSON reader and UserOutcome variant. The first-party definitions are
unchanged. With three codegen units this emitted 13,201 bytes with
16 custom calls. With five the duplicate-field paths share code and
the frame is 0x328. The dependency path remap fixes a separate
82-byte vs 61-byte location mismatch. The compiler settings describe
a reproducer, not a claim about the original build.

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12.3, pyelftools 0.33.
Run from repository root with fresh work paths. Both builds replay
the same comparison and bytes. Add --write to the first object check
to regenerate. The offline replay checks extent, rejects a reversed
table at each site and detects corruption of each main case entry.
It accepts changes confined to the final GOT operand in the qualified
comparison and rejects a change to its preceding instruction.

```sh
p=research/work-items/RE-005-i3912-user-outcome-json
bash "$p/build.sh" work/user25c work/user25depsc
bash "$p/build.sh" work/user25d work/user25depsd
python3 -B "$p/check.py" --build work/user25c
python3 -B "$p/check.py" --build work/user25d
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Registration uses check.py --register and make catalogue. Next test
the two newtype helpers with the broader set of buffered readers.
