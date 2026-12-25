# RE-009 #3910 · Linked archive scan, table trackers and slot scan

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [original reference audit](../RE-009-i3910-storage-reference-check/)
found 16 differences in these five Storage callers. The same classifier
accepts **14 of those 16 fields** in three Rust links. The two remaining
differences are both in the archive scan. The nine references to a
writable argument cache stay separate. All 181 previously accepted fields
remain accepted.

| Start | Role | Size | Object equal | Linked equal A | Fields | Accepted before | Accepted now | Writable | Different |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x2698000 | Archive height range | 1,484 | 1,330 | 1,334 | 41 | 33 | 39 | 0 | 2 |
| 0x3704210 | Storage slot tracker | 1,635 | 1,461 | 1,466 | 45 | 39 | 42 | 3 | 0 |
| 0x3704880 | Bytecode tracker | 1,523 | 1,348 | 1,352 | 45 | 41 | 42 | 3 | 0 |
| 0x3704e80 | Account tracker | 1,543 | 1,369 | 1,374 | 45 | 41 | 42 | 3 | 0 |
| 0x3d4a1f0 | Slot prefix scan | 1,097 | 990 | 982 | 30 | 27 | 30 | 0 | 0 |
| Total | | 7,282 | 6,498 | 6,508 | 206 | 181 | 195 | 9 | 2 |

All 6,458 bytes outside the four-byte RELAs agree. The 206 fields consist
of 115 GOTPCREL, 65 PLT32 and 26 PC32 operands. Object counts use the
compiler's unlinked instructions. Linked counts use each ELF's own
addresses, so they can vary. The five FDE lengths, CFI programs, CIE
contents, personalities and exception tables agree, covering 70 call
sites. These are existing Storage windows. No byte registration, new
ownership, joint node build or progress gate follows.

## What the field comparison checks

[replay.py](replay.py) uses the unchanged classifier and ELF reader from
[load-reference](../RE-009-i3910-load-reference/). For each group it
compares the post-ThinLTO objects, finds the live caller by symbol and
FDE in the linked ELF, and resolves its actual operands. It checks
function bytes outside each callee's own RELAs, imported names, constant
and pointer records, panic locations and the shared cache. It discards
the audit's temporary overlay of observed displacements.

The three earlier placements supplied separate predictions. The replay
uses the entire [archive scan](../RE-009-i3910-archive-scan-match/placed.hex),
the first 4,701 bytes of the [trackers](../RE-009-i3910-tracker-placement/placed.bin)
and the first 1,097 bytes of the [checkpoint](../RE-009-i3910-checkpoint-placement/anchored.bin).
The latter slice has no deferred operands. The two held-out fold fields
in the larger checkpoint experiment lie outside it. The replay checks
each file hash, all 7,282 predicted bytes and every decoded field
against #115. It then compares the referents of the newly built Rust
objects and links. Classification reads the target operands directly.
It is a test of the predictions and the compiled references.

[records.json](records.json) contains the five classifier records in VA
order. [links.json](links.json) preserves the raw object and linked
caller bytes, linked addresses, hashes, frame data, each resolved
reference and the rejected helper bodies. [fields.tsv](fields.tsv)
gives the two classes and destinations for every field. Base columns
apply the recorded delta before following a GOT or PLT entry. Six fields
have delta 24, the other 200 have zero. The classifier accepts 80 code,
98 symbol, 11 location and six data references.

## Compiler evidence and controls

* The [native archive scanner](../RE-009-i3910-archive-scan-match/),
  key prefix and height key share a reader module. The key builder
  exposes the same vector length bound as the block table. The compile
  retains a dynamic concatenation plus [row-link](../RE-009-i3910-row-link/)
  users of the pair, map and transaction types. The archive library
  has 32 codegen units at optimization level 3. The final ThinLTO link
  uses level 2. The two key calls at +0x87 and +0x9d reach a 241-byte
  helper, the prefix at +0xaa a 224-byte helper and the decoder at
  +0x338 a 398-byte helper. The iterator panic at +0x4e1 has the
  RocksDB source suffix `src/db_iterator.rs`, line 109, column 51.
  The +0x5b4 call reaches the 194-byte vector cleanup.
* At +0x4c5, the 514-byte in-place projection differs from `0x231bc30`
  at 119 bytes outside its 12 fields, starting at +0x134. At +0x4f9,
  the pair cleanup has 620 bytes versus 696 at `0x26b51d0`. This build
  calls a vector destructor where the node loops over 40-byte receipts.
  The separately placed projection and pair drop remain independent
  evidence. No alternate compiler body is substituted into this link.
  Six alternative key parsers have distinct extents. Retaining the
  original error instead of converting it to unit gives the same
  1,484-byte scan outside the fields, so that source choice is ambiguous.
* The three [table entries](../RE-009-i3910-table-entry-count/) share a
  single library with the real cached-argument accessor from node115-base.
  Five final codegen units keep the 411-byte slot prefix at both +0x11e
  and +0x1dd. All three trackers reach the same 406-byte concat through
  +0x159, +0x128 and +0x12e respectively. With four units each caller
  still matches, but the concat fails at seven non-field positions.
  Changing the slow-path threshold from 5,000 to 5,001 changes one byte
  per caller, at decimal offsets 830, 750 and 769 respectively.
* All nine writable references resolve to one `ARGUMENTS` cell. The
  initial 32 bytes agree with `0x64f01c0`, including state 3 at +24.
  Each has one relative relocation at +0. The linked initializer has
  2,452 bytes versus 2,364 at `0x1568de0`. Neither identity of this
  code nor the runtime contents of the cell are established.
* The [slot scan](../RE-009-i3910-slot-scan-match/) uses the 96-byte
  [owned row](../RE-009-i3923-abci-slot-row-drop/) directly. The +0x3ee
  and +0x414 calls now reach one 94-byte vector release. Its 164-byte
  walker reaches the 56-byte tuple cleanup. A retained vector reservation
  and an append user with alignment 32 keep allocation branches live.
  They are compiler controls, with no claim about application types.
  The +0x2c2 GOT slot reaches the 100-byte growth function. Its +0x36
  call reaches the 233-byte allocation helper. Removing reservation or
  the aligned append context gives the 48-byte and 88-byte alternatives
  respectively, while preserving the scanner's own code outside RELAs.

[controls.py](controls.py) also follows 11 named helpers through the
actual calls and verifies their own fields. [controls.json](controls.json)
retains those diagnostics separately. The two tracker helpers pass
23/23 fields. The five growth and row release helpers pass 15/15.
The archive group passes 32/39. A unique function match in the original
classifier can conceal a different child. Both key helpers call a
406-byte concat versus 392 at `0x231fef0`. The decoder reaches
11,709/12,255 bytes for the wire reader, 12/430 for stored input
encoding and 393/454 for the error formatter. Two vector cleanup
calls reach the 555-byte row release shape, but its callees differ.
The FDEs of `0x26a7a70` and `0x3da4c20` have four extra terminal
DW_CFA_nop bytes in the new links, checked by the repository's
instruction-aware `trimmed`. This secondary sample is outside all
five caller counts.

## Reproduction

Use Linux x86-64, rustc and Cargo 1.95.0, LLVM and LLD 22.1.2,
GNU binutils, g++, libclang, Python 3.12, the repository Python
dependencies and the offline registry cache of
[db-table-delete](../RE-009-node115-db-table-delete/). The latter
supplies Rust bindings. The actual shared links use RocksDB and Snappy
archives from the vendored checkpoint build with LZ4, Zstd, bzip2 and
zlib. The linker uses `-z defs` and `--no-relax` for both shared
libraries. The archive reader is a separate Cargo PIE. The Cargo
archive graph and the temporary registry lock both resolve bytes
1.11.1. The Cargo probe uses the vendored Serde 1.0.228 graph.
The registry build for the shared objects resolves Serde 1.0.230.
The static comparisons never execute any probe or the captured ELF.

From the checkout root, replay the recorded evidence first.

```sh
set -eu
p=research/work-items/RE-009-i3910-scan-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/replay.py"
```

The following rebuilds use separate Rust target directories and reuse
the two native archives from the first build. A prebuilt pair can also
be supplied to the first command through `NATIVE_DIR`. The compiler
scripts need fresh names under `work/` and a checkout path without
spaces. A fresh replay compares the emitted fields with the records
after normalizing only source-path prefixes by the classifier's rule.
The original capture used `--write` with two builds. Their source inputs
came from the integration worktree while it was being assembled. The
[checksums](inputs.sha256) correspond to revision
`ff4f64cdc1ce52546e824625647824f2a264e3a4`. The original two
private archive copies had an exact Serde 1.0.228 requirement in place
of that revision's broader constraint. The lock still selects 1.0.228.
The other changed file, `submit.rs`, requires the disabled archive-index
feature. Build A's slot link was rebuilt after adding the retained
reservation. Build B compiled that version from the start.

```sh
bash "$p/build.sh" scan-ref-a
if [ -z "${NATIVE_DIR:-}" ]; then
    export NATIVE_DIR="$(dirname "$(find work/scan-ref-a/native-target -name librocksdb.a -print -quit)")"
fi
bash "$p/build.sh" scan-ref-b
python3 -B "$p/replay.py" work/scan-ref-a work/scan-ref-b
python3 -B "$p/controls.py" work/scan-ref-a work/scan-ref-b
```

[offline.log](offline.log) records the offline builds and the negative
checks. Flipping the low bit of any one of the 206 linked or 206
predicted displacements is rejected. Additional checks reject a missing
field, truncation, damaged unwind or code hash, wrong location, altered
cell name and corrupted constant. Neither runtime behavior, the full
native ABI, the dynamic Bytes vtable nor transitive Storage identity is
determined by these comparisons.
