# RE-009 #3923 · Locus captures through the Rayon zip callback

Linux x86-64 node #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The probe builds on `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Overlap checked against `7d2f6c337a`. All addresses are ELF virtual
addresses with exclusive ends. Static reads of the captured artifact only.
Only independently compiled Rust tests ran.

## Which boundary launches the Locus group?

The [capture table](../RE-009-node115-locus-context-root-captures/captures.tsv)
identifies 16 compact checkpoint inputs. At `0x2b7f5bc` and `0x54423cc`
two root builders load descriptors `0x644b2d0` and `0x64a8160`. Both
describe 128 bytes aligned to eight, with no drop, visit `0x3d2a000`
and create `0x3d29f50`. [parallel.rs](parallel.rs) reconstructs that
128-byte receiver as 16 references. The first one points to Context,
whose equally sized receiver has a different table at `0x6479380`.
The distinction between loading a captured pointer and computing a
member address is checked on every input.

The visitor pairs the 16 captures with their method tables, rejects
a leaf with status 1 or a child count other than 16 with status 3,
and zips mutable destination slots with an owned array of singleton
groups. The call at `0x3d2a515` resolves to the vendored
[Rayon 1.10.0 zip producer callback](../../../src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src/iter/zip.rs)
`CallbackB::callback`. The local worker lookup at `0x3ddbdc4` selects
`0x5bbd780`. The fallback at `0x3ddbdd9` uses GOT slot `0x64e4e70`
for `0x5bbc210`. The call at `0x3ddbe23` selects the split dispatcher
`0x3ebe3f0`. Its serial path selects `0x457ccb0`. The new build's
dispatcher and worker reproduce the exact unplaced excerpts of the
[earlier worker probe](../RE-002-rayon-locus-worker/).

| Compared FDE | Owner | Bytes | Raw equal | Equal outside relocations | Same-size FDEs | Fixed-byte matches |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x3d2a000..0x3d2a522` | abci | 1,314 | 1,247 | 1,246 / 1,246 | 8 | 1 |
| `0x3ddbda0..0x3ddbe37` | foundation, vendored-crates | 151 | 140 | 139 / 139 | 105 | 1 |

Only the Locus visitor adds a [code window](../../byte-windows/abci-locus-parallel.json).
The callback already has registration `node115-harness-units-b-3ddbda0` in
[the harness census](../RE-001-node115-harness-units-b/). We retain its
independent comparison and verify the identical object-body digest.

[Unplaced STT_FUNC bodies](bodies.bin) and [records](records.json) retain
every raw difference, frame comparison, relocation and bound operand.
The visitor has 16 PC32 displacements and one PLT32. The callback has
two PLT32 and one GOTPCREL. Each field is four bytes with addend −4.
The full FDE, CIE and unwind records of both compared functions match
without trimming. Resolving the recorded targets at the native VAs
reproduces every byte. That placement check earns no extra raw credit.

Three [data windows](../../data-windows/abci-locus-parallel.json) cover
the two outer tables and Context. One compiled outer vtable witnesses
both physical copies. All 120 file bytes equal the object tables. The six
zero-filled method words have genuine absolute object relocations and
matching `R_X86_64_RELATIVE` slots in the target. This leaves 72 fixed bytes.
The other tables in [tables.bin](tables.bin) are supporting observations.

## Nested path and compiler controls

[nested.rs](nested.rs) supplies typed Context, SpotClearinghouse, SpotMeta,
its nested child, and FeeTracker receivers. The projection at root ordinal
2 enters SpotClearinghouse, its ordinal 0 enters SpotMeta, and ordinal 11
there enters the 21-field child. [fields.tsv](fields.tsv) records the 88
ordered positions. The outer offset column refers to the capture vector,
and all nested offsets are relative to the referenced receiver. Names and
opaque local tags are probe choices. Numeric tags identify delegated leaf
boundaries. In particular, the recorded SpotMeta ordinal 1 visit is the
entry `0x3d1dd70` before its jump to `0x3d6b5c0`.

[check_locus.py](check_locus.py) reconstructs the setup from the ELF,
checks 67 distinct tables and 176 dynamic method or drop words, and
checks each compiled method's role. The five serial visits qualify
together at 5,055/5,055 fixed bytes in 5,319 bytes. They already appear
in [bound fields](../RE-001-node115-bound-fields/). The six constructors
share one 14-child implementation. The [auxiliary excerpts](witnesses.bin)
also include the registry, dispatcher and worker. These receive no new
code credit.

[build.py](build.py) builds the same source using two probe configurations.

* One codegen unit with `-Cllvm-args=-inline-threshold=0` retains a
  shared callback for 16 and 59 children. Dropping the 59-slot use
  inlines the callback and produces 1,377 bytes at the visitor.
  This configuration matches all six visits and emits an 86-byte callback.
* ThinLTO with 16 codegen units retains the same mangled callback
  reference. It matches the callback, dispatcher, worker and all six
  constructors. Its outer visitor is 1,023 bytes. Retaining the slot
  drop address follows the earlier worker probe.

The profile differences are recorded as unqualified object bytes.
The probes do not establish a single matching build or the producer's
compiler settings. The TLS helper in this build is 19 bytes versus 17
in the target. Its object references `WORKER_THREAD_STATE` and
`__tls_get_addr`. The target uses `fs:[0]` and offset −0x488. The worker's
slot destructor is 366 bytes versus 316. Recursive drops, real leaf
writers, scheduler behavior in the node and complete checkpoint output
remain outside this result.

## Offline verification

From the repository root on Linux x86-64, using Python 3.12.3,
Capstone 5.0.7, rustc 1.95.0 (`59807616e`, LLVM 22.1.2) and Cargo
1.95.0. [The locked Rayon graph](../RE-002-node115-abci-rayon-joins/Cargo.lock)
uses the local vendored sources. The build uses one Cargo job, Rust
edition 2024, checked overflow, `-O` and one LLVM thread. It imports
[the root interfaces](../../../src/node115-db/src/root_dispatch.rs),
[SnapshotRoot](../../../src/node115-db/src/snapshot_root.rs) and the
[buffered payload model](../RE-009-node115-abci-root-node-drop/probe.rs).
The input hashes are in the records.

```sh
p=research/work-items/RE-009-node115-abci-locus-parallel
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check_locus.py"
python3 -B tests/test_abci_locus_parallel_115.py -v
```

The [offline log](offline.log) records two builds per profile, sharing
only locked dependency builds. A second run reproduced it byte for byte.
Both optimization levels pass the [Rust tests](tests.rs), including
bad node kinds and arities, failure and retry at each of 83 delegated
leaf positions in a one-worker pool, and repeated visits in a four-worker
pool without assuming cross-slot order. Swapping `next_oid` with
`next_lid` preserves every descriptor and the function extent but
changes fixed bytes 164 and 184. Substituting the other same-layout
child table, redirecting a relocation, changing the opcode, or shortening
the frame each fails the relevant check.

No milestone change. A remaining question is which compiler context
preserves the 16-slot input materialization and the inlined worker
lookup in the same executable.
