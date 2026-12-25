# RE-009 #3910 · Foundation cleanup calls reached by Storage

The 20 held-out functions matched **4,630 of 4,630 bytes**, including
**130 of 130** predicted operands. The prior Foundation wave 5 records
matched 4,470 bytes literally and masked 43 four-byte fields. The new
comparison has no masks. Twelve bytes under the previous masks already
agreed, so the gain is 160 literal bytes.

The sole target is Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [original records](previous.json) come from
`49bd592fdcd0d9d4d4c80d981ad292c909b182c2`. All identifiers and owners stay
in Foundation, with 14 rust-core, five vendored-crates and one rust-alloc.
The [Storage ledger](../RE-009-i3910-storage-integration/) supplies 21
direct calls and four RELATIVE slots reaching the 20 functions. Two calls
come directly from Storage. The others run through dependencies.
This is a static placement result. It adds no function, data, unwind or
first-party ownership credit. The four separately scoped wave 5 addresses
`0x187f1b0`, `0x2327c00`, `0x24f9cd0` and `0x2a02000` are outside this test.

| Role on the observed paths | Functions | Raw before | Raw now | Fields | Previously masked fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| Nested archive map | 5 | 1,409 | 1,485 | 40 | 20 |
| Vector of system transactions | 5 | 452 | 470 | 20 | 5 |
| Transaction drop | 2 | 1,266 | 1,274 | 16 | 2 |
| System transaction drop | 2 | 538 | 558 | 18 | 6 |
| Optional receipt | 1 | 216 | 220 | 6 | 1 |
| Error construction and cleanup | 4 | 425 | 443 | 20 | 5 |
| Bytecode Arc cleanup | 1 | 164 | 180 | 10 | 4 |

## Independent placement

[inputs.py](inputs.py) extracts historical unlinked compiler sections
and the relocation triples. The older reports also contain target fields.
Only the offset, kind, addend and width are consumed from those reports.
The source bytes have four zeros at each of the 130 disjoint fields.
[predict.py](predict.py) runs with every byte of all 20 functions replaced
and their FDE starts removed from the index. Two runs with fills 00 and CC
gave the same [first plan](prediction.json), SHA-256
`9105e26ffea35811c45f6e139acb2aef2d55b5a3cbda9b09d1e6824cbe60c4ec`.
[blind.log](blind.log) records the two digests before comparing the original
image. This is retrospective work with historical hashes available.

The plan has 69 GOTPCREL, 54 PLT32 and seven PC32 fields. Each four-byte
word is computed as `S + A − P`, with addend −4 and field address P.
Unanimous outside copies supply 69 GOT slots, each checked against its
unique RELATIVE binding. The unwind import follows its JUMP_SLOT and
the PLT jump. The remaining fields use the evidence below.
[placed.bin](placed.bin) contains the resulting compiler bytes in the order
and at the offsets in [comparison.json](comparison.json).

### Archive maps and vectors

For five parent drops, the normal paths call the inner vector, tree and
slice releases. The unwind paths call the held-out wrappers. The
[row objects](../RE-009-i3910-row-link/objects.json) exhibit this symbol
sharing. The same rule predicts all five additional unheld caller pairs.
There are multiple alternatives of identical shape.

* `0x26b51d0`, `0x2781840` and `0x2a978d0` identify the vector at
  `0x2327e80`, tree at `0x24812e0` and three uses of `0x24af750`.
* `0x51c4ee0` and `0x57e3180` identify `0x5b4df60`, `0x5254400` and
  `0x57dcb00`. The 792-byte parent above has no full matching compiler
  model here. Its 197, 425, 456, 467, 544, 753 and 768 operand offsets
  are observed in the disjoint caller.

The 431-byte vector at `0x3da4d20` calls the transaction, optional receipt,
log and system item at +101, +293, +334 and +400. These predict all three
specific calls at `0x3d916f0` and the log call at `0x3d93e60`. The sibling
at `0x5b4df60` provides a disjoint check. Seven unheld 637-byte drops agree
on switch offsets 43, 312, 71 and 158. Enumerating aligned signed cells in
`.rodata` selects one four-entry table per function, including `0x5ea108`
for `0x23097b0` and `0x7bddb4` for `0x3d8e650`. A signed wrapper can share
this drop shape. These paths alone do not distinguish every Rust alias.

### The other system item

[capture.py](capture.py) extracted 13 sections from the existing Linux
[decode-full](../RE-009-i3910-decode-full/) Rust 1.95.0 post-ThinLTO
objects on Boat 09. [objects.json](objects.json) preserves all five file
hashes, CGU1 section identities, compiler bytes, symbols and frame records.
The 649-byte binary and 647-byte array visitors each have one disjoint
match. Both reach `0x26b1f80` at +608 and release the vector through
`0x26b5ba0`.

* The local transaction symbol at +13 is the one used at +582 in the
  701-byte visitor. The normal transaction symbol at +497 and +624 is
  different. The visitor with those normal calls to `0x23097b0` reaches
  `0x26aeb20` at +582. The local compiler child is 644 bytes while the
  observed destination is 637 bytes. Symbol sharing supplies the placement.
  Neither the 644-byte child nor the 441-byte standalone probe has a
  matching unheld section. Both losses remain in the plan.
* Two distinct log-vector readers agree on `0x2309a30` at +221 and on
  a 239-byte vector release at `0x26b3fa0`. Three optional receipt
  candidates use that log. Only `0x26b4090` immediately follows the
  aligned vector release. It is also the only candidate within 16 KiB
  of the item. The paired layout and proximity rule predict +187 in both
  disjoint 279-byte copies. This inference assumes the same local grouping
  of promoted symbols, which is a linker property of this build.

### Error tables and Arc cleanup

Six constructor groups have a 114-byte object drop, a 72-byte front
drop and a 90-byte boxed error release. The latter has two trait tables
32 bytes apart with size 80 and alignment 8. The method table at `0x6408ba0`
points to four aligned bodies immediately before `0x1696070`. The remaining boxed release `0x1695d00` shares the 316-byte
cleanup with both unheld drops. The other five constructor groups check
the pairing. `0x4303220` supplies `0x6484648` and `0x4230e90`. The front
method in that table selects `0x3f80af0` for both held-out drops.
Three other tables pair `0x14cbd30` with `0x14cb740` and select
`0x1553950`. Two outside tables exercise the same rule. The method counts
and the shared code establish a layout on these paths. They do not prove
the original concrete error types.

The [journal compiler object](../RE-009-i3910-journal-placement/compiler.json)
names the ArcInner bytecode cleanup on both calls from `0x3916520`.
The Once panic literal occurs 36 times. Of six matching envelope drops,
only `0x38fe1d0` lies within 4 KiB of `0x38fe850`. All six neighboring
uses within 16 KiB select `0x7a1742` and `0x646edc0`. The descriptor
identifies `std/src/sys/sync/once/futex.rs` at line 91, column 18. This
placement assumes local diagnostic pooling. Other copies have the same
text and source location at other addresses.

## Validation and limits

[verify.py](verify.py) checks every complete FDE and the corresponding
CIE, call-frame instructions, personality, exception data and type
references against independently selected peers. Thirteen functions
also have matching typed compiler frames. The two transaction drops have
no LSDA. [offline.log](offline.log) records 4,630 rejected byte flips,
130 shifted fields and 140 wrong destinations. All 43 old masks accept
a corruption that the exact comparison rejects. Four older same-extent
census candidates fail even after masking. Their full comparisons remain
in the historical chains. No node or generated executable ran.

From the repository root with the pinned node, Python and Capstone installed,
run the stored evidence check and optional local history replay.

```sh
p=research/work-items/RE-009-i3910-wave540
(cd "$p" && sha256sum --check MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -O "$p/verify.py" --historical
```

`--historical` needs the baseline git object. [provenance.json](provenance.json)
binds the seven original shards, 52 packet files and 40 matching prior
input hashes. One earlier decode-full pin for the separate
`storage-reference-check/verify.py` differs at the baseline. Both hashes
are retained. The comparison script is outside the compiler stage.
Current archive source files are not inputs to this replay.

For direct comparison of retained decode-full build objects, pass the
Linux release `deps` directory with `--deps`. The
[previous stage](../RE-009-i3910-decode-full/stage.py) and
[build options](../RE-009-i3910-decode-full/build.sh) identify the cargo
probe. Exact whole-object hashes depend on those original inputs and
the compiler environment. The optional `--propose PATH` writes replacements
to a separate file without changing any registry. Global Storage gates,
transitive helper equivalence and full link reproduction remain open.
