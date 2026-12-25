# RE-009 #3910 · Archive point task and parent JoinHandle

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Both existing Storage rows are Tokio
dependencies. This packet improves placement of their compiler sections.
It adds no code windows or first-party credit and changes no gate.

## Measured comparisons

| Section | Bytes | Raw equal | Outside fields | Placed equal |
| --- | ---: | ---: | ---: | ---: |
| 0x2b2be60..0x2b2c4f1 blocking point task | 1,681 | 1,370 | 1,364/1,364 | 1,681 |
| 0x2e4b3d0..0x2e4b532 parent join poll | 354 | 299 | 299/299 | 354 |
| 0x604944 task dispatch | 16 | 0 | four PC32 entries | 16 |
| 0x1180248 task FDE | 108 | 97 | three frame references | 108 |
| 0x263fbc task LSDA | 196 | 196 | entire table | 196 |
| 0x11b35e0 join FDE | 84 | 73 | three frame references | 84 |
| 0x289d78 join LSDA | 52 | 52 | entire table | 52 |

[Records](records.json) preserve the raw differences, every compiler field,
assignments and candidate sets. [Code](placed.bin) and [data](data.bin)
contain the predictions in record order. No placement mask remains. The
[replay](verify.py) authenticates the ELF, then supplies the predictor two
copies with all seven ranges replaced by 0xcc and 0x00 in turn. Both
predictions must agree before comparison with the original. The five data
addresses in the exclusion list serve only as guard bounds. Point and join
addresses also identify the two requested FDEs.

## How the references are assigned

[Bindings](bindings.py) and [placement](predict.py) use the retained
[point task object](../RE-009-i3910-point-task/), its compiler RELA names,
addends, first logged object FDE and compiler LSDA. The earlier linked
destinations, switch base, linked table bytes and TLS values do not feed
placement. The [join input](join-object.json) is a fresh post-ThinLTO
extraction from the [modeled task output](../RE-009-i3912-block-read-join-poll/).
The [extractor](extract_join.py) verifies the earlier unlinked code,
relocation symbols and CFI. It discards section prefixes and compiler
symbol suffixes when comparing names. The compiler LSDA includes three
padding bytes beyond the prior 49-byte parsed table.

* Searching indexed FDEs for the [unplaced point and future objects](../RE-009-i3910-point-placement/objects.json)
  selects one of each. The future at 0x2a191e0 calls the factory at
  0x2b3ddb0 and the join poll. The factory's RIP load selects 0x6449510.
  Its seven dynamic callbacks and the three words 1056, 32 and 48 agree
  with the [compiler table](../RE-009-i3910-point-spawn/). The table
  has the only RELATIVE selecting the point task. The disjoint output
  callback at +24 supplies the Result destructor. The +48 shutdown path
  supplies cancel, complete and Cell. Dealloc, join-handle drop, abort
  and shutdown agree on the Cell. The Stage calls in the Cell, output,
  cancel, complete, join-handle drop and the unique [panic guard](../RE-009-i3910-storage-residual-rebuilds/)
  agree. The 547-byte [cancel object](../RE-002-node115-part-vendored-crates-13-tokio-cancel-task/)
  independently selects the same FDE.
* The [range task](../RE-009-node115-archive-task-ownership/) at 0x2b230d0
  supplies the notified, reference-count, unexpected-stage and twice-run
  panic pairs. The target file suffixes, line and column and literal bytes
  are checked. The two outer reader futures account for two Location records
  with the same path. The only other record points to db/src/block_reader.rs
  at 29:26. That assignment and the compiler's anonymous-label roles are
  inferences. The sibling poll's two reader drops select 0x2ac5080. Eight
  50-byte copies have the same non-field bytes and two GOT destinations.
  The prediction assumes the sibling's copy is shared by the two blocking
  tasks. This copy is distinct from the outer future's 0x29f5570.
* The 364-byte KV compiler poll uniquely selects 0x2e4b110 and supplies
  both context destructors, register, cooperative scheduling and defer
  references. To identify the modeled Poll drop, the checker follows the
  output callback and Stage to the same Result destructor, 0x2a978d0.
  Fourteen indexed bodies contain its success sequence up to the first
  direct cleanup. Only 0x2ded1b0 returns immediately for Pending word 4,
  then tests JoinError 3 and ReaderError 2 in that sequence. Five further
  direct calls agree with the Result drop. That selects both references.
  Its 904-byte body still exceeds the stand-in's 244 bytes.
* The other GOT references use disjoint loads and matching RELATIVE slots.
  memcpy and _Unwind_Resume use named ELF imports. The ordinary signed
  fields use S + A − P. Eight initial-exec references become seven
  register-preserving mov instructions and one lea at task +0x665.
  A disjoint task at 0x2b1d460 also uses lea. The context value −0x1130
  agrees across the guard, cancel and both sibling polls. The panic-count
  pair is −0x460 plus addends 0 and 8 in cancel and range cleanup.
* Independent controls bracket the dispatch array. The preceding task's
  second four-way table and the following task's first table leave a
  16-byte gap. The four compiler addends predict every entry relative to
  that gap, starting with zero RELA placeholders. The .eh_frame_hdr
  selects each FDE. Adjacent frames share a CIE matching the join object's
  template with [rust_eh_personality](../RE-009-abci-begin-join/) at
  0x5cad7b0. The predecessor's type table, negative filter, empty list and
  four-byte alignment predict each LSDA start. This compares against the
  existing ELF layout. It does not reconstruct the linker's full layout.

## Verification

Change types: non-ui

Proof of change: [raw comparisons and operands](records.json),
[compiler build](compile.log) and [offline checks](offline.log).
The compile-only join extraction used rustc 1.95.0 (59807616e), Tokio
1.53.1, ThinLTO, checked overflow and 16 units on Linux x86-64. The
point compiler input uses the previous Tokio 1.52.3 two-unit build.
The versions describe the probes. The [source-location differences](../RE-009-i3910-a-point-versions/)
remain. The output type, binary-wide TLS layout, all transitive helpers
and global task behavior remain open. Neither probe nor captured program
runs in this comparison.

Test results: Each of 87 reference changes and omissions fails exact
comparison, as do all 2,491 single-position bit flips, one-byte shifts
and truncations. Controls also invalidate eight TLS instructions, change
seven callback slots and try every alternate reader copy. Two swapped
range slots survived an initial length-only test. The additional Cell
and Stage checks reject those substitutions.

From the repository root, with Python 3.12, pyelftools 0.33 and
Capstone 5.0.7, run the static replay. The optional Rust rebuild requires
the existing locked driver probe's cached dependencies.

```sh
set -eu
d=research/work-items/RE-009-i3910-task-link
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$d/inputs.sha256"
mkdir -p work
python3 -B "$d/verify.py" >work/task-link.log
cmp "$d/offline.log" work/task-link.log
nice -n 19 bash "$d/build-join.sh" work/task-link-join
```

Use [the original recipe](../RE-009-i3910-point-task/README.md) to
rebuild the point task. `verify.py --write` regenerates the two binary
excerpts and records. The optional `--replacements PATH` produces review
rows with the original IDs, dependency tags and complete prior candidates.
