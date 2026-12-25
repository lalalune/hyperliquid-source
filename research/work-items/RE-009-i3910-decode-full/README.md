# RE-009 #3910 · Archive reader and byte visitor in one link

The Rust build reproduces **172 of 172 immediate references** in the
12,255-byte reader at `0x1968f20..0x196beff`. Its actual call at
`+0x670` reaches the 1,983-byte sequence visitor, which matches all
47 references at `0x183e710`. Both results come from the same Linux
x86-64 executable. The sole target is node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## What changed

[The original comparison](../RE-009-i3910-storage-integration/baseline/)
matched 145 reader references. [The first linked reader](../RE-009-i3910-decode-reference/)
raised this to 163. [The cleanup comparison](../RE-009-i3910-decode-followup/)
reached 171, with a 1,687-byte visitor. Using five codegen units on that
earlier source alone produced a 1,935-byte visitor and 169 successful
references, including regressions at `+0x1d5` and `+0x81e`. See
[the previous controls](../RE-009-i3910-decode-followup/profiles.tsv).

[stage.py](stage.py) uses the same locked dependencies and checked
admission path, with five codegen units for the probe and 16 for its
dependencies. The probe now also instantiates the reader for a vector
of height and archive-row pairs. [layout.rs](layout.rs) places the
single-variant block enum, sealed block, header and body in the checked
block module. The system transaction is declared beside the archive
row. Their serde declarations follow the pinned archive crate's names,
field order and defaults. The original receipt, signed transaction,
transaction, address and map types remain in use.

The checked module retains the addresses of the real receipt and
transaction destructors through a non-inlined helper. These source
boundaries let the compiler share the out-of-line byte decoders and
cleanup routines in one link. They are a reconstruction hypothesis.
Neither original module boundaries nor the upstream Cargo profile are
known. The probe uses the earlier checked conversion and restricted
error model, including the tag-357 path. No target bytes, fixed helper
addresses or stubs enter the build.

## Evidence and limits

[records.json](records.json) preserves the original `refs.windows`
and `verify.check` classifications. The reader has 99 code, 29 data,
five table, 26 symbol and 13 source-location matches.
[history.tsv](history.tsv) follows the 27 originally disputed calls.
[changes.tsv](changes.tsv) compares this link against the 171-reference
reader and all 11 of its previously matched helpers. It preserves every
earlier successful class. The new visitor adds 47 successful child
fields. Three former helpers gain another nine.

| #115 helper | Before | This link |
| --- | ---: | ---: |
| `0x183e710` | no body match | 47/47 |
| `0x1896930` | 4/8 | 8/8 |
| `0x18a49a0` | 20/24 | 24/24 |
| `0x247ce10` | 0/1 | 1/1 |

**The 12 helpers still have 13 unresolved references** among 154
fields. Two belong to `0x188f050`, two to `0x18bdbb0`, one to
`0x2327e80` and eight to `0x41d5d90`. Twelve have class `other` and
one has class `callees`. The helper denominator covers 5,864 bytes in
the twelve distinct destinations of the original 27 calls. It is
separate from the reader, and deeper descendants remain open.

[object.bin](object.bin) is the emitted post-ThinLTO reader.
[linked.bin](linked.bin) and [visitor.bin](visitor.bin) come from the
rebuilt executable. [link.json](link.json) records the 54 PC32,
69 PLT32 and 49 GOTPCREL operands. Replaying all of them recovers the
linked reader bytes exactly. Only these 172 four-byte fields are
masked for the reader instruction comparison, leaving 11,567 bytes.
The visitor comparison masks 47 four-byte fields, leaving 1,795 bytes.
The normalized SHA-256 values are
`36f4d17c44ca7ddd899333ad12f860a049642d0a60f20715f857f2eec32f8bf5`
and
`d84568b285c735d3cf3d2025b20a3e55dd73729519b36b2d3e6e648a95d739fa`,
respectively. The comparison reads the node operands for verification.
It does not establish independent placement, raw equality with a
different ELF layout, transitive equivalence, behavior on live data or
completion of Storage.

[children.py](children.py) follows the parent's object relocations to
resolve eight local definitions by section and offset, and four
cross-object definitions by exact exported symbol. This disambiguates
same-named cleanup routines emitted into several codegen units.
It verifies the actual linked destinations on all 27 uses. For the
reader and each of those twelve helpers, both ET_REL and final ELF
match the node on range, call-frame instructions, CIE, personality,
parsed LSDA and type references under the existing unwind comparison.
See [unwind.json](unwind.json), [children.json](children.json) and
[children.tsv](children.tsv). The visitor's FDE at `0x1087f08` is 80
bytes, with 145 parsed LSDA bytes at `0x1a4b38`.

## Reproduce

From the repository root with the pinned target, Python dependencies,
Linux x86-64 Rust 1.95.0 and the offline dependencies available, run

```sh
p=research/work-items/RE-009-i3910-decode-full
(cd "$p" && sha256sum --check MANIFEST.sha256)
sha256sum --quiet --check "$p/PINNED.sha256"
python3 -B "$p/replay.py"
python3 -B "$p/children.py"
bash "$p/build.sh"
```

The Python commands validate stored evidence. The shell command stages
fresh source and a fresh Cargo target, then repeats the comparisons
against real objects and the linked ELF. It never runs either executable.
[offline.log](offline.log) records tool versions, input hashes and
selected output including the initial discovery comparison. Cleaning
up whitespace in the staged source changed whole-object and ELF
digests. The first strict replay caught that difference. The three clean builds produced the same executable, SHA-256
`68dd5dccfda1c414418b07a7cb89dbcd44bd552c58e8df8ddd6dbbb81c4e86af`.
The package uses that build throughout. Its reader, visitor and all 13
records also agree byte for byte with the discovery run.

The scripts reject 602 corruptions across 172 reader destinations,
172 linked operands, 99 callee fingerprints, one instruction, four
unwind fields and 154 child destinations.
