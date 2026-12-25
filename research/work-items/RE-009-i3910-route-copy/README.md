# RE-009 · #3910 · Loaded EVM storage table release

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry input at `9eea34cf5015d8a1707e4c6096dbd29160cc1e22`.
Offline reconstruction, no captured execution.

## Result

`node115-dcopy-2ddea30` now has **153/153 raw equal bytes** in one complete
FDE, up from 147/153 in the earlier registration. The six differing bytes
at +61, +86, +87, +113, +136 and +137 were in four unresolved operands.
The old source at `0x5b0d4b0` has a different writer and tree pair.
[Ownership and type evidence](OWNERSHIP.md) is separate. This replaces a
candidate in place, adds no coverage span and claims no new data rows.

## Prediction

[replay.py](replay.py) overwrites both 153-byte bodies as well as the
selected 60-byte FDE and 36-byte LSDA before inference. It repeats the
prediction with zeroes and 0xcc and compares the entire results. The
unwind header supplies the selected FDE address. Its two physical neighbors
delimit the FDE and LSDA, and the previous FDE selects the CIE. The
compiler's CIE pointer is checked in the object and reset to zero for
linking. Recalculation of the personality, CIE, function and LSDA
displacements also matches all 32 shared CIE, 60 FDE and 36 LSDA bytes.

A Rust 1.95.0 [layout witness](loaded.rs) extends the
[route release probe](../RE-009-i3910-route-release-shape/README.md).
The compiler emits 123 raw equal bytes, including 121/121 outside eight
signed PC-relative fields. Each value uses the predicted destination
minus 4 minus the address of the field. No masks remain after placement.

| Field offset | Destination | Disjoint witness |
| --- | --- | --- |
| 24 | 0x64df4a0 → 0x635de30 | Inlined first prefix release at parent +0x1f |
| 44 | 0x64e20f0 → 0x1697b60 | Parent +0x33 after decrement of the Arc at +0x38 |
| 60, 112 | 0x2df9c40 | Parent +0x43 and +0x32f, sibling writer on both paths |
| 85, 135 | 0x247e4e0 | 72-byte tree entry and shared operands of the two preceding trees |
| 143 | 0x63f0a50 | Parent +0x38a and +0x491, PLT slot for `_Unwind_Resume` |
| 149 | 0x64df4c0 → 0x1680cab | Parent +0x35c and +0x3c4 cleanup failures |

The parent is `0x2df9560` and the sibling at offset 0x908 is `0x2ddc850`.
The loader's router cleanups and loaded-table drops agree on each tree
stride, 36, 48 and 72 bytes. The first two parent trees at `0x246e590`
and `0x2471a30` agree on all six tree operands including the particular
`navigate.rs` panic location at `0x642fba8`. Those operands also reproduce
both trees from the [independent insertion and release probe](../RE-009-node115-pending-tree-release/README.md).
Linking its 72-byte entry drop at each of 84 full 849-byte FDEs identifies
one raw match at `0x247e4e0`. The two other opcode matches use locations
`0x646ebc0` and `0x64a36e8`. The replay also checks the corresponding
ten wrappers under five other parents after making the prediction.

[comparison.json](comparison.json) retains target bytes, prelink and
linked results, exact disjoint instructions, offsets, controls and child
mismatches. All 291 one-byte corruptions fail the raw comparison, as do
five wrong writer, tree or archive placements which would pass comparison
outside the fields. The alternate compiler build without the extra
`DailyLiner` drop reference emitted 139-byte wrappers
([baseline.nm](baseline.nm)). Retaining that reference within the loaded
module yields the observed writer sign tests and 153-byte drops. This
is a build condition, not evidence for the original source module.

The local nested writer emits 450 bytes against 163 and the local tree
differs in 14 bytes near +67 and +500. The tree prediction above uses the
separately compiled insertion probe. The linked wrapper result does not
establish the nested types, equivalence of the local child bodies,
database I/O or whole-ELF identity.

## Reproduction

Change types: non-ui

Run from repository root with Rust 1.95.0 on x86-64 Linux, locked crates
cached, Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The first command
builds and runs only the synthetic fixture. It checks the layout, Arc count,
absent and populated map cases, and extracts all three complete object
records before comparing them with [compiler.json](compiler.json).

```sh
p=research/work-items/RE-009-i3910-route-copy
bash "$p/build.sh" "$(mktemp -d)/probe"
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Clean build](build.log) uses `$BUILD` for its temporary directory. The
[static replay](offline.log) records generation and a separate check.
