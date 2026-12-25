# RE-009 #3910 · Two local snapshot record drops

This comparison covers two existing first-party Storage windows on Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The
[prior registration](../RE-001-node115-exact-copy-registration/strict.json)
already had raw equality after filling fields. This packet independently
places nine fields per body and removes **72 bytes of masks**. It adds
zero raw-equal bytes, zero functions and zero data windows.

| Entry | Compiler raw | Prior raw | Prior mask | Predicted raw | Final mask |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x2ee7a10` | 261/297 | 297/297 | 36 | 297/297 | 0 |
| `0x3d8fc80` | 261/297 | 297/297 | 36 | 297/297 | 0 |

## Sources and observations

[The probe](probe.rs) retains the unmodified
[Storage Record](../../../src/node115-db/src/snapshot.rs) destructor,
its slice drop and a vector element cleanup. The type is a 168-byte
ownership projection. Two Linux x86-64 builds with rustc 1.95.0, LLVM
22.1.2, one codegen unit, checked overflow and the existing
[allocator shim](../RE-009-i3910-storage-snapshot-drops-wave2/jem_shim.rs)
produce identical 8,080-byte ELF relocatable objects. See the
[build log](build.log), [extractor](capture.py) and
[unlinked compiler sections](compiler.json). The compiler emits an
object only. No captured program or probe executes.

The assembler already resolves calls at +0x60 and +0xd0 to the local
entry. The [separate multi-unit compiler capture](../RE-009-i3910-record-unwind/sections.json)
leaves those two references as PLT32 fields. Binding just those two
to the local definition makes the two compiler bodies identical. Their
FDE programs, exception tables and CIEs agree after accounting for the
different object-relative CIE distance. The remaining nine fields are
all zero before placement.

## How the two entries and destinations are derived

[The replay](replay.py) hides both bodies, both FDEs and their index
rows, both exception tables and both search entries together. It
clears the frame cache and removes both FDE lookup keys. Two different
fills must yield identical predictions and witnesses. The earlier
strict-copy report and source are read only after both predictions.

* Exactly one 119-byte outside FDE matches the generated vector
  cleanup outside its four compiler fields. Both calls at
  `0x2eea880+0x30` and `+0x5f` identify `0x2ee7a10`. Replacing the
  four fields with these bindings and the common runtime targets must
  reproduce the entire caller. The generated 103-byte slice drop has
  a different calling convention and extent.
* Among complete 1,045-byte FDEs, `0x3d84b60` has two calls preceded
  by addresses of fields at +8 and +16 from RBX. The immediately
  following loads use +176 and +184 respectively. Both differences
  are 168. The calls at +0x187 and +0x2b5 agree on `0x3d8fc80`.
  This evidence establishes the two local argument spans. It leaves
  the enclosing type and its other paths unresolved.
* The whole previously linked allocator, cleanup panic and personality
  witnesses match three disjoint FDEs. Unique RELATIVE slots identify
  `_rjem_sdallocx` at slot `0x64df4a0`, `panic_in_cleanup` at
  `0x64df4c0` and the personality at `0x64efa28`. The named
  `_Unwind_Resume` jump slot `0x64ee178` identifies its PLT stub
  `0x63f0a50`. Each body uses six deallocation slots, one cleanup panic
  slot and two resume calls. Each displacement is the destination plus
  the compiler addend −4 minus the field address.
* A competing locality hypothesis takes the nearest outside recursive
  root, `0x230af10`. It fails at both calls in each body. The other
  disjoint root `0x5b1e430` and the other held copy fail as well.
  [The comparison](comparison.json) retains the outside sibling census
  and every single-call and paired-call negative. The local calls
  require no editing of the compiler's record bytes.

## Independent unwind check

| Entry | Left and right records with LSDAs | FDE | LSDA | Header entry |
| --- | --- | --- | --- | --- |
| `0x2ee7a10` | `0x2ee7920`, `0x2ee7e50` | `0x11bc748` | `0x28f878` | `0xbf2f54` |
| `0x3d8fc80` | `0x3d8fae0`, `0x3d8fdb0` | `0x1266dc4` | `0x309c38` | `0xc27224` |

On both sides the neighboring exception-bearing FDEs agree on the
CIE. They bracket exactly 104 FDE bytes and 28 aligned exception
bytes each. The predictor rebases the CIE distance, start and LSDA
references and checks the personality binding. The search table uses
the rank of each caller-derived entry among outside function starts.
All 280 predicted bytes match. The [FDEs](../../data-windows/unwind-eh-frame.json),
[search entries](../../data-windows/elf-layout-data-w2.json) and
[25-byte parsed LSDAs](../../data-windows/elf-layout-data-w1.json) already
have registrations. The three trailing alignment zeros per LSDA are
checked only. This packet claims no extra coverage for padding.

[The offline log](offline.log) records 874 rejected single-byte changes,
18 omitted relocation fields, 18 alternate child assignments, two caller
mutations and two unwind gap shifts. Controls also reject malformed
RELA kinds, widths and addends and an attempt to use a held witness.
[The placed code](placed.bin) is indexed by `records[].source_offset`.
All unwind predictions and comparisons are in `unwind_checks[]`.

## Reproduce

Use Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Run the compiler
check on Linux x86-64 with Rust 1.95.0. Static replay also works on
an analysis host with the pinned #115 artifact.

```sh
d=research/work-items/RE-009-i3910-node168-pair
python3 -B "$d/capture.py"
python3 -B "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Each script accepts `--record` to regenerate its own outputs. The two
window owners remain unchanged. These results establish the projected
cleanup code and its local linkage. They leave the semantic identity
of the opaque words, ownership of other callers, snapshot format and
whole-component equivalence open.
