# RE-009 #3910 · EvmTxLookup in the archive transaction read

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target addresses are ELF VAs. Static analysis only. Only newly compiled
synthetic Rust tests ran.

## Evidence

**Non-UI reconstruction.** One existing `evm` window,
`elf-rmp-message-readers-1a17fb0`, spans `[0x1a17fb0,0x1a194ec)`.
The archive lookup reaches this reader. Its [previous record](previous.json)
has **5,115/5,436** equal bytes before placement. The independent predictions
give **5,436/5,436** with no masks, a gain of **321**. No new window, owner,
dependency, storage coverage or completion gate is claimed.

A second test follows all 83 immediate references in one real ThinLTO link.
The [unchanged reference classifier](../RE-009-i3910-storage-reference-check/verify.py)
accepts **83/83** in [records.json](records.json), comprising 50 code,
18 data, 11 source locations, three relative tables and one external symbol.
The two results answer different questions. [placed.bin](placed.bin) uses
the inferred node layout. The actual linked reader starts at `0x3c6b0` in
the new Rust ELF and has its **own** displacements. [compiler.json](compiler.json)
includes the original ET_REL bytes, real linker records, linked bytes,
classified references, unwind details and all four cases below.
[comparison.json](comparison.json) keeps every formerly different byte
offset. No target operand is used to construct the predictions.

## Source and callers

[stage.py](stage.py) checks and extracts the current archive
[index.rs](../../../src/node115-db/archive-block/index.rs) declaration,
Base64 helper and receiver-free `Table::lookup` verbatim. The probe calls
them with a borrowed byte slice. [exercise.rs](exercise.rs) discards errors
as `Table::read` does and retains a second use of IgnoredAny following
[the archive visitor](../RE-009-i3910-archive-tx-placement/).
This is an isolated Rust reader link. The existing
[index reference experiment](../RE-009-i3910-index-reference/) covers
the separate native pin acquisition and its 950-byte caller.

* `0x2a26ad5` and `0x2a2712c` call `0x2698760`. The two enclosing functions
  test presence then load the locator words. The second path is also described
  in [receipt handlers](../RE-011-i3922-receipt-handlers/).
* The sole direct call found to the reader is `0x2698909`. Its caller
  initializes depth 32 at `0x26988f8`, compares the returned tag with 9 at
  `0x269890e`, saves 16 bytes and releases the pin. It does not test for
  remaining bytes before success. The diagnostic path writes absence at
  `0x2698a6a`. In the Rust link, `archive_lookup::read` at `0x4c370` supplies
  depth 32, calls the measured Rust reader at operand `+0x4e` and checks
  tag 9. This wrapper's 413 bytes are outside the comparison.
* The predicted `+0x158` call reaches `0x19ccaf0`. Its three recursive
  operands are `+0x13c`, `+0x158` and `+0x1bc`. The tests exercise an
  unknown map value with 30 and 31 nested one-element arrays.

[Five tests](tests.rs) pass in [build.log](build.log), including reversed,
numeric and binary field names, duplicate and missing fields, unsigned limits,
every truncation of a two-wide-u64 value, trailing data, recursion, binary
sequences and an error that includes the original bytes as Base64. A complete
three-byte binary payload can yield two fields and ignore the last byte.
A three-element array and a truncated binary payload fail. These are tests
of reconstructed code. They are not observations from running the node.
No demonstrated mismatch warrants a production reader change.

## Compiler controls

| Case | Reader bytes | Immediate matches | Numeric visitors in bytes | Error drop | CFA bytes |
|---|---:|---:|---|---:|---:|
| Earlier index-reference, each of three links | 5,436 | 72/83 | 699, 734, 798 | 56 | outside this replay |
| No retained invalid_length, ET_REL only | 5,408 | excluded | — | — | 68 |
| trial, default allocator | 5,436 | 66/83 | 702, 734, 780 | 235 | 72 |
| jem, same rlib and jemalloc | 5,436 | 73/83 | 702, 734, 780 | 56 | 68 |
| scalars, extra Deserialize user | 5,436 | 83/83 | 699, 734, 798 | 56 | 72 |
| linked, crate name archive_lookup | 5,436 | 83/83 | 699, 734, 798 | 56 | 68 |

The earlier links disagree on 11 registry versus vendor source paths.
Their original verdicts remain. The 5,408-byte control has 79 relocations.
Taking the address of `invalid_length` in [retain.rs](retain.rs) retains
two pairs of LEAs in the full reader, with operands at `+0xfaf`, `+0xfb6`,
`+0x1196` and `+0x119d`. The additional synthetic user in
[scalars.rs](scalars.rs) forces a wider set of real numeric visitors, changing
the generated bodies reached by ten immediate fields. This includes the
734-byte function whose size alone failed to distinguish them. The 16-entry
tuple is a compiler context control only. There is no assertion that such a
tuple is stored on disk or that the original build used these crate names.
No combined score from different links is used.

[scalars.log](scalars.log), [linked.log](linked.log) and [repeat.log](repeat.log)
record the builds. Two new directories sharing the same pinned rlibs yielded
byte-identical library objects, linker input objects and executable
`2be2e5f9c1f0bdce072b2b860d669bf0da8ce83125a6038c7159cdee20c5b6c9`.
Changing the crate name moved the reader away from the end of its object's
`.eh_frame`. The scalars case has four additional trailing DW_CFA_nop bytes.
The linked case needs no CFA padding exception.

The node FDE at `0x109a7fc` is 84 bytes. Compare all but its CIE pointer and
initial PC `[4,12)` and LSDA pointer `[17,21)`. Compare the 32-byte CIE
`0x103d604` outside `[19,23)` and separately verify the personality slot
`0x64efa28` maps to `0x5cad7b0`. The selected Rust link and both of its
object stages agree on the 68-byte CFA stream, personality, 14 exception
sites, types, filters and 89 decoded LSDA bytes. Both object exception
sections also match all 92 physical bytes at `0x1b2798` including padding.
Unwind metadata is outside the text score.

## Independent placement

[rust38.py](rust38.py) extracts [detached.json](detached.json) from the
actual compiler objects before loading #115. It separately uses the original
classifier, discards its target-derived overlay and checks linked addresses
with the existing `--emit-relocs` verifier. [model38.py](model38.py) gives
the solver just the ET_REL shapes and the unlinked Rust roles from
[the message reader models](../RE-002-node115-elf-rmp-message-readers/).
The registered model's body and all role-relative field positions agree.
No measured peer-to-target mapping, classifier result, historical prediction,
or original target body digest enters [solve38.py](solve38.py).

Two passes remove the whole measured text with different fills before
indexing. Direct and crossing reads are refused. The solver uses the known
FDE address and extent, other records of this same ELF, the compiled shapes
and the following inferences. [prediction.json](prediction.json) records
every destination, symbol base and original addend. Each signed displacement
uses `S + A - P` with four bytes of storage.

* **60 fields.** Search outside FDEs for exact masked compiler bodies in
  the same `any_inner` family, at least 1,000 bytes. 208 distinct FDEs
  qualify. Each shared role must agree at the nearest two lower and two
  higher FDEs containing it. Repeated fields in a single function count
  once. Across 21 roles, leave-one-out calibration on external readers
  gives 3,561 agreements, 193 abstentions and zero opposing predictions.
  This is a local linkage assumption. The choices include several different
  copies elsewhere. Each selected function must match its compiler shape.
  The source locations also match path suffix, line and column.
* **Three switch operands.** Search every four-byte boundary in `.rodata`
  for all 468, 243 and 225 compiled labels. All three unique starts agree
  with one physical symbol at `0x51ed1c` and addends −4, 896 and 968.
* **Six labels and one sequence call.** `blockNumber` alone occurs six
  times and `index` 394 times. The ordered pair followed immediately by
  `struct EvmTxLookup with 2 elements` is unique at `0x5c9816`.
  Its length-34 descriptor selects `0x18110a0` from four compiled sequence
  shapes. Both error paths require the descriptor, the same Expected
  table and the same invalid-length function.
* **Five typed calls.** Follow the Expected table and its exact formatter
  text `struct EvmTxLookup`, including the length operand. Three direct
  helpers share one table. The numeric visitor reaches a separate formatter
  of the same literal. Each compiler shape has a single typed candidate.
* **Eight calls to otherwise ambiguous copies.** Group the three field
  visitor methods by a shared `field identifier` formatter. Across
  `.text` (83,719,936 bytes), search E8/E9 direct branches and RIP references
  with disp32 at instruction end, require FDE-based instruction decoding
  and also inspect dynamic relative pointers. Of 886 complete triples,
  2,655 of 2,658 methods have external calls. Only the three using
  `0x642c858` have none. The 104 matching numeric helpers have 104 distinct
  slots. Only `0x64e3658` has no external use. This deduction assumes every
  other retained copy is referenced by a surveyed form. Computed references,
  code outside FDEs, aliases or retention without a use could invalidate
  that hypothesis. Additional and missing uses both invalidate the selection.

The approaches are tested on this known binary. They are conditional
linkage explanations, not proof of the original build graph. In particular
the [earlier index](../RE-009-i3910-index-reference/blind.py) used this
reader as a witness for two other functions. Those predictions play no role
here. Immediate function comparisons use the existing checker's normalization
of child relocation fields. No recursive helper or whole-ELF equivalence is
claimed.

## Reproduce

Use repository root, the pinned node and Python 3.12 with NumPy, Capstone
and pyelftools. [offline.log](offline.log) and [capture.log](capture.log)
record versions, checks, controls and outcomes. Replay both fills, every
text-byte flip, each destination change, the invalid brackets and uses,
switch changes, call binding, classifier, GOT and unwind corruptions.

```bash
p=research/work-items/RE-009-i3910-lookup38
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify38.py"
```

For a fresh Linux x86-64 compile use Rust 1.95.0, LLD and the offline
vendored [envelope graph](../RE-009-i3910-envelope-link/build.sh).
The existing build's `vec3/archive.cmd` and `vec3/application.cmd`
identify the actual rlibs. Set `DEPS` to their absolute directory if the
release cache is outside that graph. Only the scratch Rust test program
runs. New output directories are required.

```bash
g=work/lookup38-deps
d=work/lookup38-replay
bash research/work-items/RE-009-i3910-envelope-link/build.sh "$g" vec3
bash "$p/rebuild.sh" "$d" "$g"
python3 -B "$p/rust38.py" "$d"
cmp "$d/records.json" "$p/records.json"
python3 -B "$p/verify38.py" --output "$d/evidence"
cmp "$d/evidence/placed.bin" "$p/placed.bin"
```

To retest just the selected link, append `--linked` to the rebuild and
capture commands. This skips the test executable too. `export38.py OUT`
prepares the replacement and supplemental evidence digests for review.
It leaves the repository registry unchanged.
