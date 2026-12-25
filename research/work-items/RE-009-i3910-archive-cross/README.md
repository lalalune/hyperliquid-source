# RE-009 #3910 · Archive submission across Rust crates

The block store at **0x5828a30** survives replacing the small stand-ins
with a typed 992-byte row, a real tracker scan, a rolling writer, derived
serialization and the RocksDB Rust wrapper. The same ThinLTO build also
reproduces the 406-byte caller and the 373-byte submit function. The
tracker remains two bytes short. No new window, denominator or gate change.

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends. This extends
the [standalone block store](../RE-009-i3910-storage-dec24-block-write/)
from 5a8dd2bcae9754ab69a95107be844da4539a318b and the earlier
[private store](../RE-009-i3910-archive-private/). All comparisons are
static. The probe produces an archive of compiler objects and never opens
a database or executes a node.

## Observed connections

The node's FDE at 0x137f30c spans 0x5828a30..0x5828f7b, 318 instructions,
1,355 bytes. Its text hash is
`b5ee41d8976300df897f28131df763d6aaffb603083bfad18ae286efd870049d`.
The corresponding unplaced symbol has SHA-256
`d4a13b317f86d44e5f540484576a5bc863dc258ffae32f009037473fb8bfa4b6`,
identical to the standalone comparison. The evidence here is that the
following definitions coexist in one build and call one another.

* The [forwarder](../RE-009-i3910-archive-forward/) at 0x5b57860 passes
  three distinct stores to the height, transaction and block writers.
  The calls are at 0x5b57909, 0x5b57973 and 0x5b579af. Their submit
  calls at 0x57c4fc2, 0x57c573d and 0x5828e9a all reach 0x58287c0.
  All three compiler references resolve to one DBCommon::write definition.
* The block store calls the tracker at 0x5828b02. The tracker and the
  store share the same key builder. The tracker and the key builder
  share a prefix builder. The prefix and key functions in turn share
  concat and the two-vector destructor.
* The MessagePack calls at 0x5828c54 and 0x5828d26 resolve to one
  [five-field encoder](../RE-011-evm-archive-rmp-5af60d0/) at 0x5af60d0.
  The [log route](../RE-009-i3910-archive-lines/) at 0x5828bc2 reaches
  0x4e3a980, then 0x50e4c70. Its inner call at 0x50e4d3e selects the
  JSON specialization at 0x5af62f0. Both compiler paths use the same
  five names in order. The 32-unit JSON build puts the final key in
  a separate 55-byte function. Its call and data are retained too.
* All three rolling writers have identical unplaced text. Their type
  arguments and calls to 0x50dfa20, 0x50e32a0 and 0x50e4c70 distinguish
  the three rows. The two block destructors illustrate the opposite
  ambiguity. The same Rust symbol spelling is local to separate object
  sections. The caller's unwind at 0x5b579e3 reaches 0x5b222f0, while
  0x5828eb9 and 0x5828f68 in the store reach 0x57e3180.

## Whole-function results

The `linked` build uses 32 final codegen units. The table counts each
target once within this comparison. It includes 1,287 instructions in
12 complete FDEs. Eleven unwind records agree, and submit differs in
trailing DW_CFA_nop padding. These are existing windows. The placements
are hypotheses checked on the same release.

| Function | Node | Raw equal | Equal outside RELA | Placed equal |
| --- | --- | ---: | ---: | ---: |
| Forwarder | 0x5b57860 | 366 | 362/362 | 406/406 |
| Block store | 0x5828a30 | 1,261 | 1,239/1,239 | 1,355/1,355 |
| Row key | 0x57c48f0 | 210 | 200/200 | 244/244 |
| Prefix | 0x57c4620 | 216 | 208/208 | 240/240 |
| Concatenate | 0x5b3df10 | 378 | 370/370 | 406/406 |
| Drop key parts | 0x57d8780 | 42 | 40/40 | 48/48 |
| Block MessagePack | 0x5af60d0 | 464 | 461/461 | 533/533 |
| I/O error drop | 0x57e1970 | 191 | 186/186 | 206/206 |
| Height journal | 0x4e3c1e0 | 439 | 437/437 | 477/477 |
| Transaction journal | 0x4e3ab60 | 439 | 437/437 | 477/477 |
| Block journal | 0x4e3a980 | 439 | 437/437 | 477/477 |
| Submit | 0x58287c0 | 318 | 301/301 | 373/373 |
| **Within this build** | | **4,763** | **4,678/4,678** | **5,242/5,242** |

[extract.py](extract.py) follows section indices for local references
and requires a unique definition for each selected external Rust edge.
It starts at `route` and checks 28 call sites covering 26 caller/child
pairs. [bindings.py](bindings.py) applies only the 141 actual four-byte
RELA fields of the 12 bodies, with PC32, PLT32 or GOTPCREL type, zero
initial bytes and addend −4. Each displacement is computed as S + A − P
and verified against the corresponding decoded operand. Branches and
registers retain their compiler bytes. Direct callees, GOT addends, PLT
unwind and dynamic imports are checked separately. Full data and child
equivalence remain open.

The concat panic record matches the native source path and line 204,
column 1. The submit panic message and line 3195, column 9 agree.
Its vendored file name under the remapped checkout takes 64 bytes
against 63 in the node. The file and Location data differ even with
every byte of submit text placed. Both ABS64 file references are checked.

## Controls and gaps

[cases.txt](cases.txt) fixes every build. The 24-unit `anchor` gives the
same block text as `linked`, with a 370-byte submit and three changed
inner line writers. At eight units, `compact` restores the 373-byte
submit, but the store loses the five-byte LEA that supplies the third
tracker argument. The store and tracker then occupy the same codegen
unit. Removal of the unused unit-key reference is a compiler explanation
consistent with this observation. The CGU count of the original build
is unknown.

* Returning the two encoder results directly instead of propagating
  each error with `?` gives the earlier 1,332-byte store in both
  the 32- and 24-unit builds. The 24-unit saturating-only and vector
  controls give 1,340 and 1,365 bytes respectively.
* A little-endian key produces a 241-byte helper with unchanged
  1,355-byte store text. In the 32-unit build it also changes submit
  to 370 bytes. Changing the scan threshold from 5,000 to 5,001
  changes only tracker text and preserves its length. The 24-unit
  suffix-endian and wrapping-count controls give 1,606 and 1,668 bytes.
* Renaming `receipts` to `receiptz` preserves all 21 selected text
  sections in both control sets. The change appears in the data
  behind the MessagePack PC32 field at +196 and in the JSON projection.
  Identical text alone accepts this wrong label. The literal check
  detects it. The replay also rejects swapping equal-text journals,
  redirecting a local drop and changing either file pointer.

The remaining nine comparisons in `linked` are the height and transaction
writers (1,453/1,840 and 1,809/1,967 bytes), tracker (1,623/1,625),
outer and inner releases (581/555 and 581/620), height, transaction
and block lines (786/819, 664/712 and 644/679), and JSON body (374/355).
[The earlier index-store study](../RE-009-i3910-storage-dec24-row-writes/)
used different fallback placement and inlining. In this experiment one
generic loop supplies all three stores. The two index bodies fall short.

[projection.rs](projection.rs) verifies sizes and offsets at compile time.
It models a 920-byte store group and uses a typed five-field archive row.
Unknown internal bytes of the header, 336-byte transaction representation,
sealed wire conversion, hash resolution, cache fill and outer observer
remain projections or opaque calls. The scan error type and branch
names are inferred. The rolling and EVM harnesses also retain their
original stand-ins. The RocksDB C interface uses the existing
[bindings-only crate](../RE-009-node115-db-table-delete/rocks-sys/).
No runtime, durability, cross-table atomicity, full serializer, full
call graph or whole-ELF equivalence follows.

## Reproduce

Use Linux x86-64 with rustc 1.95.0, LLVM 22.1.2, GNU binutils, libclang,
Python 3.12 and Capstone 5.0.7. The locked registry crates must be cached.
The build uses one Cargo job and one LLVM thread. It imports the existing
row loop and adapts its bounds for the borrowed journal. The table, codec,
tracker and rolling writer are separate upstream rlibs. The final static
archive uses the vendored EVM serializer with its original wire patch and
a C-layout outer record. Serde 1.0.229 supplies the typed encoders.
The separate dependency build also resolves 1.0.230 in its own lockfile.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-cross
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py" --self-test
out=work/archive-cross-fresh
bash "$p/build.sh" "$out"
python3 -B "$p/verify.py" --work "$out" --self-test
```

[records.json](records.json) indexes the raw post-ThinLTO bodies in
[bodies.bin](bodies.bin). Equal byte strings share file storage only.
[results.json](results.json) records the three comparison builds, native
frames, linked sites and placement rows. [matrix.tsv](matrix.tsv) gives
every fixed-offset comparison including negative controls. Missing bytes
are unequal. Unplaced rows count only compiler fields that fall within
the target extent. [offline.log](offline.log) records the offline replay.
The fresh-build check accounts for path-dependent Rust crate hashes,
v0 backreferences, promoted-data suffixes and section indices while
retaining body bytes, field offsets, widths, types, addends, frame
records, typed links, literals and compiler member assignments.
