# RE-010 #3912 · The 24 action-wire unwind records in open.tsv

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. Static build and comparison only. The
captured binary and the harness executables were never run.

## Result

All 16 functions marked `none` in the [original snapshot](open.tsv) now have
compiled records in [unwind.jsonl](unwind.jsonl). The first pass retained the 166 original records.
The second pass preserved the seven superseded rows in [padding-before.jsonl](padding-before.jsonl). The new comparisons cover 2,004 bytes of .eh_frame FDEs and
3,127 bytes of .gcc_except_table data. The compiled CIE, personality, frame
program and exception table match for each function. Recomputing the FDE
link fields also gives the stored target bytes in all 16 cases. The table
address comes from the target FDE. Its contents come from the object.

[The offline log](followup.log) lists the object body hashes, the byte counts
before and after excluding the actual object relocations, and the results per
function. The 16 complete extents span 72,359 code bytes. The relocatable
objects have 67,311 raw-equal bytes. All 66,667 bytes outside 1,423
four-byte relocation fields agree. These are existing code windows. No new
code coverage, independent relocation resolution or gate change is claimed.

## Why the earlier builds missed them

- The two `UserOutcomeAction` readers and their field readers come from the
  two-unit full harness of RE-005-i3912-decoders-unit-layouts. Use the decoder
  at `003754555d9`. Each object function serves two separately compared targets.
- The action destructor at `0x51c1f00` has 4,278 bytes with the decoder at
  `e992f99cc2e`. Restoring the source of `3551548163e2` gives 4,179 bytes.
  The two child-vault readers also require an older source, `249cdb886537`.
  The original set wrappers and the ThinLTO import limit of 200 are retained.
- The direct reader at `0x3bfe5b0` uses the eight-unit harness at
  `21e47a6a927`. The lockfile predates the addition of the bytes dependency.
  An offline resolution in a scratch copy of the newer decoder did not give
  the function. The original harness and lockfile give the exact compiled
  body hash stored by RE-002-node115-harness-rematch-07. The first comparison
  used the saved objects from a failed final link (allocator omitted,
  undefined sdallocx). Only the Rust objects are required.
  Rebuilding direct_all with -Clinker=true succeeds. Four symbol instances
  in two objects match outside relocations and give the same frame, so the
  unwind comparison cannot identify a unique map instantiation.
- For `0x2d44b30`, `0x59352a0` and `0x5935530` the original builder-share
  models gave four extra trailing DW_CFA_nop bytes. [share-siblings.sh](share-siblings.sh)
  adds another function that visits owned builder rows and can unwind.
  The vector form preserves the 954-byte code shape, the box form preserves
  the 645-byte shape. Neither changes check_shares. Both give an 84-byte
  FDE instead of 88. This establishes a sufficient compilation context.
  The original neighboring source is unknown.
- One build of RE-005-i3912-hip3-local-clone supplies both Hip3 clones,
  at `0x5201f30` and `0x5b58140`. A GCC 16 internal compiler error building
  jemalloc was bypassed with JEMALLOC_OVERRIDE pointing to the local static
  library built from the same vendored allocator by RE-009-i3923-hip3-deploy-clone-115.
- The compact envelope at `0x36c5720` comes from the retained Rust object in
  RE-005-i3912-envelope-neighbors/payload. The SendMultiSig record at
  `0x3bc9b20` comes from the first ordinary build of RE-010-node115-action-struct-hash.
  The pretty vote writer at `0x46d1dd0` comes from RE-005-i3912-validator-vote-json-siblings.
  Its zero-context Token addition belongs at the end of types.rs. Applying it at its old
  line now puts a struct inside EthEventId. Only the scratch copy changes. The pretty
  writer still uses the edited codec sources of its original experiment.

## Reproduce

From the repository root with Linux x86-64, Python 3.14.10, capstone,
rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU patch, binutils, and a populated
offline Cargo cache. The ledger and original snapshot were read at
`68d91687ffda4cbbcabe2a672f059168aaf5af34`. The follow-up uses the existing
records.py capture and comparison methods. The historical snapshot and its
summary remain fixed to make the before/after comparison reproducible.

```sh
p=$PWD/research/work-items/RE-010-i3912-action-wire-unwind-records
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/followup.py"
python3 -B "$p/records.py" --self-test
```

To rebuild, use a fresh directory and keep /tmp/node115-re005-i3912-decoders
free during the first build. The build script pins old source revisions, takes
the remaining harnesses from the packet checkout and leaves the compiled
objects under the fresh worktree's work/ for inspection.

```sh
git worktree add --detach work/aw-replay e992f99cc2eb9860aee38629ffe98e6a337a196e
(cd work/aw-replay && bash "$p/rebuild-followup.sh")
python3 -B "$p/followup.py" --objects work/aw-replay/work
```

The object replay requires the full function size, the original SHA-256 of
the unrelocated body, equality outside the object's own relocations and
the same resolved unwind record. See the repeated build below for local
object references. It never fills a code field from the target.
The offline replay checks every new record, then independently changes the
FDE range, frame program, CIE and LSDA of each. All 64 changes are detected.

## Second pass over the eight padded records

Each earlier frame program had four trailing DW_CFA_nop bytes beyond
the #115 program. Seven earlier records are available in full. The earlier
envelope export at `0x38d91b0` in the [closing table](../RE-010-i3912-action-wire-closing-table/unwind-other.jsonl)
contains only the frame program and exception table for this comparison.

[rebuild-padding.sh](rebuild-padding.sh) places an additional Rust function
that drops a String after a callback in each scratch build. The harness
retains a reference to it with black_box. This changes which frames the
compiler emits together. The functions under comparison are unedited.
No object bytes are cropped. This experiment shows how the compiler can
produce the observed alignment. The identity of the original neighboring
functions is unknown.

[The second log](padding.log) compares all eight previous frame programs
and confirms unchanged exception tables. The new objects match 6,934 of
7,571 code bytes before relocation and all 6,895 bytes outside 169 fields.
All 648 FDE bytes after link field computation and all 353 exception table
bytes agree. The same reply converter object serves three addresses.
All 32 single-field changes are detected. These are existing code windows.

Run from the same checkout as above. The first command only needs the
records. The second uses the signer dependencies from the first rebuild.

```sh
python3 -B "$p/followup.py" --padding
(cd work/aw-replay && bash "$p/rebuild-padding.sh")
python3 -B "$p/followup.py" --padding --objects work/aw-replay/work
```

## Repeat build

Rebuilding in separate work directories produced two failures in the
original comparison of object metadata.

```text
ValueError: adjacent-reply: missing ['0x25f77a0', '0x46de430', '0x4e4c690']
ValueError: buffered-249cdb8: missing ['0x39fa4c0', '0x3a3e650']
```

The first check stopped at the first failed group in each run. Inspecting
all 24 rows showed that nine had different local references. The second
build has the exact same 24 unrelocated function hashes as the initial
builds, recorded in [object-bodies.tsv](object-bodies.tsv). [repeat.log](repeat.log)
retains both comparisons and reports the rebuilt name, raw CIE back-pointer
and FDE relocations for every difference. For example, the hash suffix
of `msgs::describe` changed from `1cb4d5b1b5359dc6` to `fe8f12d90003a153`.

The object parser resolves the CIE back-pointer within the frame section,
the initial location to the function's section and offset, and the LSDA
relocation to the compiled table. The comparison allows three differences
in object-local metadata after resolution.

- A legacy Rust name may differ in its final 16 hexadecimal hash digits.
  The corresponding relocation must name the local function.
- FDE bytes 4 through 7 may encode a different distance to the same CIE.
- The compiler may number the local `GCC_except_table` label differently.

The comparison retains all relocation offsets, kinds and addends. It requires
the same CIE, LSDA, frame program, extent and padding. Each rebuilt record is
independently checked against #115 with recomputed link fields. The original
records and logs are unchanged. The repeated builds used existing local
allocator archives via JEMALLOC_OVERRIDE and reused the signer dependencies
for the eight padding cases. No target executable was run.

This closes the original 24-row snapshot. A fresh measurement after the
owner moves, the unmatched function bodies and independent comparisons of
callees and data are still required for #3912.
