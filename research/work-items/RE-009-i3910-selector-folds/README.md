# RE-009 #3910 — Rayon collectors on the storage inventory

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The two clean Linux builds at `7f21f18d2f` yielded the same
[comparison log](offline.log). The [placement replay](placement.log)
uses the newer [Storage registration](../RE-009-i3910-storage-dec24-par-collect/)
and disjoint callers. Both Rust probes emit the same 2,471 unplaced
bytes and equivalent roles for all 54 relocations.
All addresses are ELF virtual addresses and ends are exclusive.
The node was read as data. The probes compile offline and do not run.

## Scope and ownership

The three adjacent [inventory leads](../RE-009-i3910-storage-inventory-owners/inventory.tsv)
resolve to Rayon `iter::from_par_iter::collect_extended` instances. The 80-byte-row
pair serves the Info API snapshot writers. The 48-byte-row instance serves a
dex-registry collector. These three existing Storage windows keep the
`vendored-crates` attribution. Their placement adds no first-party bytes. No storage
milestone, function denominator or whole-node identity follows from this result.

| Caller site | Collector interval | Bridge | Fold | Row |
| --- | --- | --- | --- | ---: |
| `0x273bded` spot L4 | `0x231e880..0x231eb8b` | `0x29fa060` | `0x24e59e0` | 80 B |
| `0x2d55d53` dex registry | `0x231eb90..0x231ef21` | `0x29fc240` | `0x24e57b0` | 48 B |
| `0x273bbdd` perp L4 | `0x231ef30..0x231f23b` | `0x29fb190` | `0x24e63c0` | 80 B |

The names follow the [snapshot wrapper analysis](../RE-012-i3921-save-l4-wrappers-and-ctor/README.md)
and the [dex wrapper analysis](../RE-010-node115-dex-par-collect-wrapper/README.md).
The verifier checks the snapshot base offsets `+0x14e0` and `+0x970`, the
`0x2bdf260` call to `0x2d55d30`, the three immediate parent calls, bridge
callees, bridge-to-list cleanup edges, and the folds' 96-byte stride and
16-byte reads at bucket `+0x48`. A 20-byte key and Rust domain types are
inferences. The probe's A and B call sites label the two otherwise equal
80-byte-row instruction sequences. The branch to the specific bridge
distinguishes the target instances.

## Reproduction

Run in a Linux x86-64 checkout with the pinned artifact, rustc and Cargo
1.95.0, a C toolchain, Python, pyelftools and Capstone.

```sh
d=research/work-items/RE-009-i3910-selector-folds
python3 -B "$d/verify.py"
python3 -B "$d/placement.py"
python3 -B "$d/rebuild.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

`verify.py` rechecks the archived compiler sections and metadata against the
ELF. `rebuild.py` creates fresh Cargo projects under `work/` using the locked
[80-byte probe](../RE-009-i3910-par-collect/rebuild/) and the
[48-byte adapter](../RE-010-node115-reassess-collect/). It extracts complete
STT_FUNC sections, their RELA tables and unwind records. `--write` regenerates
`bodies.bin`, `records.json` and the compiler-only projection
[`objects.json`](objects.json). Run `placement.py --write` to regenerate
[`placed.bin`](placed.bin) and [`comparison.json`](comparison.json).
No vendored file or prior packet is edited. The sysroot source directory is remapped to the compiler's
`/rustc/<commit>` prefix for the overflow Location. Cargo package hashes and
LLVM numeric suffixes in symbol names are compared by consistent first-use
identity across checkout paths. Code, field offsets, kinds, widths, addends,
branch bytes, caller roles and target destinations are checked separately.

## Result and controls

The [earlier model](../RE-009-i3910-par-collect/README.md) established a
`LinkedList<Vec<T>>` append with checked length accumulation. Its 80-byte
probe yielded 777 bytes. The difference came from how rustc moved the
popped vector. In a scratch copy of Rayon 1.10.0, borrowing the iterator
operand as `for ref mut other in list { self.append(other); }` keeps it in
one 24-byte stack slot. No vendor edits are needed in the checkout.

Two additional checks mattered for this match.

* The empty-chunk branch must land on the length update. A build that
  jumps past it produces the same length but differs at byte +472
  (80-byte rows) or +469 (48-byte rows). Both profiles disable LLVM
  load partial redundancy elimination to retain that update.
* On reserve failure the landing pad at +689 or +810 drops the popped
  vector from `rsp+0x40`. The displacement at +717 or +839 must refer
  to the same vector drop as the output. An `Option<Vec<_>>` drop shim
  at that field can leave every fixed byte equal. The probe checks
  the Rust symbol, repeated references and target entry explicitly.
  An unconstrained Rust payload moved the two vector headers to +0 and
  +24. The L4 fixture now fixes them at +24 and +48 using a `repr(C)`
  payload. Compile-time assertions check both offsets, the 80-byte row
  and the 88-byte inner element. The verifier checks the corresponding
  loads and stride in the #115 slice destructor. The probe wraps the two
  vectors in `ManuallyDrop` and
  [takes both vectors in a separate safe destructor](row_drop.rs).
  That keeps their ownership explicit and changes the inlining costs.
  Both profiles use ThinLTO, seven codegen units, import limit 60 and
  inline threshold 235. The L4 profile sets inline memory access cost
  10. These are reproducible probe settings. The original build flags
  and precise loop spelling remain unknown.

| Start | Raw equal | Equal outside RELA | Fields | LSDA sites | Placed, no mask |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x231e880` | 711 / 779 | 707 / 707 | 18 | 9 | 779 / 779 |
| `0x231eb90` | 845 / 913 | 841 / 841 | 18 | 10 | 913 / 913 |
| `0x231ef30` | 711 / 779 | 707 / 707 | 18 | 9 | 779 / 779 |
| Total | 2,267 / 2,471 | 2,255 / 2,255 | 54 | 28 | 2,471 / 2,471 |

[negative.log](negative.log) records the rejected by-value builds, narrow
branch differences and original L4 drop shims.
[offline.log](offline.log) records the comparisons and negative controls.
The verifier rejects a one-bit change at every target byte, four mutations
of every RELA record, all six bridge swaps, three one-byte truncations,
three empty-chunk branch changes and three incorrect Option cleanup
symbols. Every substituted bridge still passes the byte mask alone.

## Placement from disjoint witnesses

[`placement.py`](placement.py) removes all three intervals from its input
image at once. It predicts every displacement twice, with the hidden
regions filled first with `0xa5` and then with `0x5a`. Both the predicted
bytes and the complete binding records must agree. Every witness read
from `.text` must fit a disjoint FDE. The only compiler inputs during
prediction are `objects.json` and `bodies.bin`. The earlier observations,
parent comparison records and unmodified target bodies are used only
after both predictions. Each four-byte field is zero in the object.
The corresponding signed value is the resolved address plus the ELF
addend minus the virtual address of the field.

* Calls in the disjoint wrappers identify the three collector addresses.
  Replay checks the four upstream parent builds outside their own
  relocation fields. Their calls remain unplaced in those builds.
* Among disjoint FDEs, two 793-byte bridges reach 790-byte folds and
  one 978-byte bridge reaches a 552-byte fold at the expected direct
  calls. The folds all read bucket +0x48 and step by 96 bytes. The
  L4 folds read a common layout at `+0x8d0` and `+0x1440`. Assuming
  the corresponding books arrays have the same offset within both
  layouts, the only translation to the wrapper pair `+0x970` and
  `+0x14e0` is `+0xa0`. This assigns both L4 bridges without using a
  displacement from either collector. Each bridge independently
  identifies its worker and list cleanup.
* Eight prior linked RE-002 bodies agree byte for byte at their disjoint
  addresses. Two `SpecFromIter` reserve-error paths, at `0x22c3850` and
  `0x22c9290`, identify the 48-byte and 80-byte vector drops. Replay
  checks the row scales and the shared reserve helper. The linked
  worker, registry, allocator and panic entries anchor the other roles.
  Unique GOT slots come from `.rela.dyn`. The external copy and unwind
  bindings use the dynamic symbol names and the PLT jump operand.
* The overflow Location has 27 copies with the same path and position.
  Two other collectors, `0x231e120` and `0x231f240`, load the same
  Location for the same overflow entry. The inference that these
  adjacent instances share that record predicts `0x642d728`. Substituting
  any other copy preserves the masked comparison and fails raw equality.

The [placement log](placement.log) records checks for rejected overlapping
reads, perturbed incoming calls, missing or duplicate bridge candidates,
changed L4 spacing, wrong slots and changed Location references. The
verifier also rejects 216 malformed RELA entries, one mutation per
placed field byte, six bridge swaps and 78 alternative Location bindings.
No relocation mask remains in the placed comparison.

## Evidence and limits

[records.json](records.json) preserves raw target bytes, original source
symbols, all 54 relocation records and targets, complete FDE and LSDA
comparisons, and the matched incoming and outgoing edges.
[bodies.bin](bodies.bin) holds the unplaced Rust sections in address order.
Only the linker-owned four-byte PC32, PLT32 and GOTPCREL fields with addend
−4 enter the mask. The verifier checks their signed displacements against the
specific #115 call, data or GOT destination. It also checks the external
`memcpy` slot, `_Unwind_Resume` PLT and jump slot, and the overflow Location
at `0x642d728` including the full source path and position
`library/core/src/iter/traits/accum.rs:204:1`.

The list cleanup and vector cleanup on the 80-byte paths reach the same
slice destructor at `0x2315b70`. Both 48-byte drops step by `0x30`.
The helper addresses and prior catalogue entries identify their roles.
This result places the three complete bodies at their observed #115
addresses. Reproducing the bridges, selector logic, row destructors,
allocator, loader state and whole ELF layout remains separate work. The 48-byte
adapter retains a synthetic selection hook, uses the existing allocator
ABI stand-in, and changes the inner element size from 152 to 16 bytes.
Its unresolved selection symbol is outside the compared body. The 80-byte
probe uses tikv-jemallocator. The two deallocator symbols resolve by role
to the same #115 GOT slot. The comparison covers the collector bodies
and their call sites. Exact application type names and values remain open.

There are no vtable references among the 54 fields.
