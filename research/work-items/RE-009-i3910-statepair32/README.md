# RE-009 #3910 · The two Info API L4 height writers

**Result.** Both complete 1,752-byte functions match after predicting all 60 compiler
relocations with both functions withheld. The 168-byte and 176-byte order families
must use different named MessagePack and pretty JSON callees. This resolves the
shorter writer pair from #3910. Both windows stay in `info-api`. Their existing
dependency windows retain their existing owners. This adds no Storage coverage.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses with exclusive ends. Analysis used
revision `f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21` and the staged #3910
evidence named in [records.json](records.json). The original two entries in
`research/byte-windows/abci-p01.json` still used relocation masks at upstream
`f6b3e15b4b8a76a654900391d81debbb791ed85f`. No executable was run for behavior.
The probes were compiled and linked offline on Linux. The capture was read statically.

| Order row | L4 callers | Height writer | Plain writer | Named wrapper | JSON sequence | Inner MessagePack sequence |
|---|---|---|---|---|---|---|
| 168 B | `0x22b6cd0`, `0x22b7510` | `0x26a5890` | `0x26a6650` | `0x2299e60` | `0x258ba80` | `0x22513d0` |
| 176 B | `0x22b6490`, `0x22b7d50` | `0x26a5f70` | `0x26a5100` | `0x2299b30` | `0x2529970` | `0x221dc30` |

## Placement with both bodies withheld

1. [compiler.py](compiler.py) extracts the actual x86-64 post-ThinLTO ET_REL
   sections from the unchanged [collection probe](../RE-009-node115-abci-collection-state-writers/README.md).
   Both height writers use the 96-byte map-row object at SHA-256
   `06c82ec0bfd3398798fa7a12597a43424a20f215f0ad6b05836c5739d4fb6466`.
   The 80-byte control shares 28 exact operand symbols in the same codegen unit.
   The two exceptions are fields +0x142 and +0x3a0. All 30 fields have a signed
   four-byte displacement and addend −4. The separate plain writer shares its
   JSON symbol with the height writer and its MessagePack symbol with the inner
   call of the named wrapper. The script checks those equalities in the compiler
   objects before inspecting the node.
2. [predict.py](predict.py) removes both bodies from every text search, removes
   both unwind index entries, and redacts the two FDEs and LSDAs. The predictor
   does not read either existing registry row or its binding list. A whole-text
   search under the compiler fields finds exactly one disjoint 80-byte-row height
   writer, at `0x26a4290`. Its references transfer the 28 common symbols, including
   the exact addresses of the literals, location and imported calls. Its own
   plain / named / inner relationship serves as a positive control.
3. The [four producers](../RE-015-node115-info-api-identity-batch-2/README.md)
   each have a 2,099-byte compiler match and point to
   `info_server/src/save_l4_snapshots.rs` at line 51, columns 80 and 45.
   At instruction offsets +0x46a and +0x53f they call a height writer and
   its unpaired counterpart. The full visible direct-reference scan finds
   these four incoming edges. Each pair of callers agrees independently.
   This scan covers direct call/jump, selected RIP-relative instructions and
   dynamic relocations. It cannot exclude computed or externally supplied calls.
4. Each unpaired writer supplies the JSON address at field +0x2a5 and the
   MessagePack address at +0x3ea. Exactly two disjoint 805-byte named wrappers
   have the required code shape. Only one per family calls the corresponding
   MessagePack sequence at field +0x273. These two joins predict the exceptional
   operands without reading the two height writers. The [snapshot encoders](../RE-006-i3921-l4-snapshot-serialize/README.md)
   provide a separate check through all six pretty, named and positional book
   adapters and their six side encoders. Both collector families call the same
   539-byte tree step at `0x238e630`.
5. Apply each original relocation using S + A − P. GOTPCREL addresses the
   slot, external PLT32 the stub. [verify.py](verify.py) repeats the prediction
   with zero and 0xcc redactions. Both the predicted bytes and the evidence
   agree across both runs. It then reopens the capture and compares without
   masks. [placed.bin](placed.bin) is the two relocated compiler bodies in
   ascending address order, SHA-256
   `d8aabffafcad2db3a50b781b7660bf5f8efb1ce91929d144118ba2d60c7ccfe1`.

| Function | Raw equal | Equal outside compiler fields | Equal after placement | FDE | LSDA |
|---|---:|---:|---:|---|---|
| `0x26a5890..0x26a5f68` | 1,638 | 1,632/1,632 | 1,752/1,752 | `0x112c948` | `0x22d56c` |
| `0x26a5f70..0x26a6648` | 1,637 | 1,632/1,632 | 1,752/1,752 | `0x112c99c` | `0x22d5bc` |

For the exception tables, the following writer at `0x26a6650` bounds two
84-byte FDEs and two 80-byte LSDAs of the compiled shape. The preceding
`0x26a55a0` frame and its cleanup table independently bound the other end.
Patching the CIE offset, start and LSDA references recovers all 168 FDE bytes.
The unmodified emitted LSDAs recover all 160 bytes. The shared 32-byte CIE
at `0x103d604` matches with personality cell `0x64efa28`. This tests an
inference about contiguous placement in this local group.

## Callees, data and controls

[callees.py](callees.py) checks all 54 call sites, including the GOT and PLT.
The union comprises 16 local destinations plus `memcpy` and `_Unwind_Resume`.
The local bodies cover 8,918 bytes with 8,302 checked directly outside their own
compiler fields, including the two already linked allocator functions. These
child comparisons do not place the children's own outstanding relocations.
[records.json](records.json) lists each destination, source, size and every site.

- [objects.json](objects.json) verifies the path-component step, case-insensitive
  extension test, both named wrappers, decimal writer, vector reserve and two
  failure helpers. The original collector stand-in emits 3,334 JSON bytes.
- [main.rs](main.rs) and [book.rs](book.rs) model a String newtype key, a
  ring/tree iterator with a forwarded size hint and two 96-byte map rows.
  The order layouts follow the linked L4 probe, with a 20-byte array standing
  in for the account. In [typed.json](typed.json) both 1,963-byte JSON
  collectors now match. This profile gives 815/1,426/740 bytes for the
  named wrapper, inner MessagePack collector and pretty snapshot adapter
  against 805/1,424/484 observed. [layout.json](layout.json) deliberately
  serializes only a count in the payload. One such link produces the 1,752,
  1,181, 805 and 1,963-byte shapes together for both families, while the
  inner collector and pretty snapshot adapter become 1,536 and 20 bytes.
  [links.py](links.py) checks 32 actual probe-link edges, including both
  compiler symbol chains per width in each link. [links.json](links.json)
  records their distinct linked addresses. No profile establishes complete
  element behavior, original source type names or full recursive equality.
- The mismatching 399/33-byte file-helper stand-ins and 191/175-byte closures
  are checked separately against the 210/561-byte [parent](../RE-009-node115-checkpoint-parent/README.md)
  and [publish](../RE-009-i3910-db-publish/README.md) probes and 198/182-byte
  [error closures](../RE-009-node115-abci-state-writer-copies/README.md).
  The two 1,424-byte [inner collectors](../RE-002-i3929-rmp-seq-layouts/README.md)
  and [allocator](../RE-002-node115-jemalloc-source-link/README.md) use independent
  prior compiler evidence. These comparisons preserve the original negatives.
- Literal content alone is ambiguous. There are 17 nonoverlapping occurrences
  of `rmp` and 1,885 of two spaces. The sibling fixes `0x4659e5` and
  `0x5f3cc0`. The location at `0x64377d8` has the correct serde_json file
  suffix and line 1989, column 9. The absolute build paths differ. Ten other
  location records share the node path pointer and line/column. Substituting
  each fails for both bodies.
- Swapping the named destination changes two bytes per writer. Swapping JSON
  changes three. Swapping both changes five. All 60 individual +1 operand
  mutations fail. The wrong row stride differs in six bytes per body outside
  compiler operands. Thus one compiler body is reusable with two distinct
  link assignments. The result is local to these two functions and this digest.

## Offline replay

From the repository root, with Python 3.12, pyelftools 0.33 and Capstone 5.0.7,
run the first command for the static check. For the optional rebuild, use a
Linux x86-64 host with Rust 1.95.0 and the locked crates already cached.
The scratch directory must be new.

```sh
p=research/work-items/RE-009-i3910-statepair32
python3 -OB "$p/verify.py"
nice -n 17 bash "$p/build.sh" work/statepair32-rebuild
python3 -OB "$p/verify.py" --rebuilt work/statepair32-rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh single-CPU builds on an existing Boat worker gave identical three
object extracts and identical linked-edge records. [build.log](build.log)
and [second-build.log](second-build.log) show the Rust and dependency versions.
Only the local scratch prefix is replaced. The linked-edge check was run after
both builds and is included as the final step of [build.sh](build.sh).
[rebuild.log](rebuild.log) and [offline.log](offline.log) give the resulting
comparisons. The replay normalizes crate and LLVM symbol suffixes, object
filenames and the host source-path location extent in the optional rebuild
comparison. The node comparisons have no such normalization. The link check
also compares the exact linked probe report, which can vary with linker layout.
