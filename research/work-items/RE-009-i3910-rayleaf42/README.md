# RE-009 #3910 — checkpoint leaf forwarders and root visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence for the Storage checkpoint path. All 20 existing windows
remain in **ABCI**. [Raw agreement](comparison.json) rises from **36 to
116 of 116 bytes**. Each original field masked four bytes. All 20 placed
fields agree on the first [comparison](pilot.log), with zero masks.
This adds no code or data windows, ownership, denominators or gate credit.
The 400 bytes of FDEs and 160 bytes of header entries are comparisons only.

## Reproduce

Run from the repository root with Python 3 and Capstone 5.0.7. The static
test needs the pinned image and [external inputs](INPUTS.sha256). Use a
fresh output directory.

```sh
p=research/work-items/RE-009-i3910-rayleaf42
d=$(mktemp -d)
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py" --propose "$d/replacements.json" > "$d/replay.log"
cmp "$d/replay.log" "$p/replay.log"
```

The optional `python3 -B "$p/snapshot.py"` compares [frozen rows](previous.json)
with three historical shards at `6c8e49ef0dc774a5656a14251c907e4bd627f446`
using local Git objects, and reproduces the two incoming-call projections.
The sidecar preserves each old row as `prior_candidate`. The replay leaves
the inventory alone. The [static log](replay.log) and [clean Linux repeat](repeat.log)
agree on the proposal SHA-256
`861c341a50a20f15eb33518432f403b30e0f69468e51392f9498c3df26deff47`.

For compiler reproduction on x86-64 Linux with rustc 1.95.0, LLVM 22.1.2
and cached dependencies, use `bash "$p/rebuild.sh" "$d/rebuild"`.
[deps.sh](deps.sh) uses two existing locked packages offline to obtain
blake3 1.7.0 and chrono 0.4.38. [build.sh](build.sh) emits relocatable
objects. [lto.sh](lto.sh) retains the post-ThinLTO constructor units via
a linker callback. No captured or generated node program runs.
[capture.py](capture.py) extracts STT_FUNC sections, aliases, relocation
targets, trait layouts and unwind metadata from compiler outputs alone.
[objects.json](objects.json) has SHA-256
`f68b0176be01abc39dae622ffc873d22b5e4840bdcf5fdc395c4440afd615014`.
Both [build](build.log) and [ThinLTO](lto.log) logs, including full object
hashes, repeated in another directory on the same Boat host with one
low-priority CPU. Different toolchains or dependency paths may change
those hashes. The projection comparison is mandatory.

## Experiment and scope of independence

This is a retrospective experiment on selected, previously studied
addresses. The prior extents, unresolved compiler sections and receiver
roles are inputs. Earlier ABCI work and its labels discuss destinations.
The Rayon slot list had already exposed the direct targets for slots 1 and
2, and the earlier timestamp analysis was available. The pilot uses a
projected incoming table for slot 36, which itself came from traversal of
that root. A separate check below reproduces this selection without the
table address. The experiment makes no claim of a previously unseen test
set.

[blind.py](blind.py) uses the unwind parser to locate and erase all 20
code ranges, FDEs and header entries at once. It removes their parsed
records and clears cached frames. [plan.py](plan.py) sees the resulting
view, object projection and [unlinked sections](inputs.json). These
sections must match the fresh object bytes, including every zero field.
Neither the previous labels nor the linked digests supply operands.
[The pilot](pilot.json) was fixed before the first raw comparison at
SHA-256 `8cebcaca4cfd242852bb329547806de70b474429cdaa900bd2925aad0f7a195b`.
Fills `00` and `cc` give identical pilots and [cross-checks](anchors.json).
The verifier opens the complete comparison image for scoring after both
predictions. It also checks the prior masks with `tools/byte_progress.py`.

[The six slots](slots.tsv) and [29 nested uses](nested.tsv) come from
[the checkpoint dispatch analysis](../RE-009-i3910-rayon41/). The
projection omits terminal and scheduling columns. [anchors.py](anchors.py)
verifies 38 distinct call sites and 24 descriptors, covering all 20
methods. It checks the same receiver register at +24 visit and +32 create,
or both GOT calls for the two direct Option payload paths. The higher-level
receiver paths and slot names rely on the earlier analysis.

## Why these destinations

[leaf.rs](leaf.rs) compiles real cross-crate trait methods. [values.rs](values.rs)
extends the existing buffered-leaf model with scalar width controls.
The 16 indirect tails have one `R_X86_64_GOTPCREL` field at +2.
The four direct tails have one `R_X86_64_PLT32` field at +1, with the
relocation naming the matching private visitor. Both use addend −4.
The only text writes encode `destination - 4 - field_address` as signed
little-endian 32-bit values in unlinked compiler sections.

| Method or pair, create first | Predicted GOT | Resolved code |
|---|---|---|
| `0x141b3b0`, `0x141b600`, `0x141b640`, `0x141b7b0`, `0x141b9a0`, `0x41ad060`, `0x43025f0`, `0x4305840` | `0x64df4f8` | `0x141a020` |
| `0x1603eb0`, `0x1603ec0` | `0x64df4c8`, `0x64df4d0` | `0x14196d0`, `0x1419900` |
| `0x44e99e0`, `0x44e99f0` | `0x64df550`, `0x64df530` | `0x14196d0`, `0x14199b0` |
| `0x457d470`, `0x457d480` | `0x64df560`, `0x64df538` | `0x14196d0`, `0x14199b0` |
| `0x3d5e950` timestamp visit | `0x64df5a0` | `0x141b1e0` |
| `0x41f8050` 20-byte visit | `0x64df600` | `0x141b9b0` |

* The unaffected constructor at `0x41f8040` shares the incoming visitor
  `0x41f8050` in another descriptor. Eleven disjoint descriptors corroborate
  the same constructor slot across several receiver layouts. The model
  [fresh](construct.rs) allocates a boxed 32 KiB buffered BLAKE3 leaf.
  Only full ThinLTO gives the 552-byte shape. It matches five distinct
  FDEs when their own references are normalized. The 248- and 236-byte
  builds match none. Constructor selection for receivers lacking their
  own same-layout witnesses is a family inference.
* The 12/4 packed timestamp and 20/1 key each have one full writer shape,
  451 and 194 bytes respectively, each with one GOT slot. The 461-byte
  alternative time model has none. The 36-byte String visit has no
  full match. Its 35-byte counterpart at `0x141b610` calls `0x141a8c0`
  directly, as in [earlier work](../RE-001-node115-abci-leaf-visitors/).
  Only its paired constructor is in scope.
* For eight-byte receivers, six unaffected method pairs constrain possible
  slots. Slot 37 decodes via `0x46f3cb0`, the number reader `0x3423120`
  and the `invalid Duration` check. Slot 11 also supplies this receiver
  from its error-duration guard. The 172-byte f64 writer is distinct from
  the 169-byte integer writers. The affected pair follows the two f64
  peers at descriptors `0x646a250` and `0x646a228`.
* The staking reader calls `0x348e980` twice at `0x31d0025` and
  `0x31d0085`, the same decoder as scheduled height. The height payload
  calls at `0x22a0fa0` and the guard field at `0x46f4560` agree on the
  Wide pair. For the reserve key, `0x3732610` names `Spot` and
  `0x3732617` enters `0x2f48380`, whose call at `0x2f48496` reaches
  `0x14b7aa0`, the prune-index decoder. The Index pair is corroborated
  by option tags and both small-list length paths. See the earlier
  [scalar](../RE-012-i11358-state-file-scalars/),
  [guard](../RE-012-i11358-state-file-guards/) and
  [tracker](../RE-012-i11358-state-file-trackers/) reader evidence.
  This inference distinguishes storage roles. The compiler actually
  aliases the usize, i64 and u64 writers. The observed GOT choices do
  not uniquely recover Rust type names or signedness.

[generate.py](generate.py) instantiates the existing map and list probes.
Retaining a separate private dispatch entry by function pointer avoids
argument promotion on lists. Ordinary list dispatch instead emits a
19-byte caller, and neither that caller nor its callee matches the
corresponding full shape. The same visitor shapes also arise from the
plain traversal without a wrapper.

| Direct jump | Endpoint | Matched callee shape | Independent selection |
|---|---|---:|---|
| `0x26e5580` | `0x22a00c0` | 531 | Spot books. Index times (8 + 1) times 32 at `0x2c53738`. Of two 288-byte-item candidates, `0x5aba6e0` has a different five-byte caller at `0x5967d80`. Selecting the one without a remaining direct caller assumes separate forwarding instances. |
| `0x4307630` | `0x3d689f0` | 408 | Perp DEX. Element-index shift by 9 at `0x55e9f4b`. Unique 512-byte-item candidate. |
| `0x43cfeb0` | `0x3d67690` | 408 | Locus +0x7c0. Drop advances by 0x510 and frees capacity times 0x510 at `0x2ac4846` and `0x2ac486d`. Unique matching list. |
| `0x430a330` | `0x3c69bc0` | 951 | Reserve map. `0x2c53701` selects +0x4038 and `0x3ce6db0` scales a row by 80. Six shapes fit key 8 and value 72. Only this one supplies four value children of 8, 8, 8, 48 bytes and repeats the key methods in child zero. |

The last check verifies the pilot's slot-36 choice independently of
`0x6474070`. The value visitor at `0x430a160` references a second
descriptor at `0x6484e70`. Both spot-book candidates also reference
the same key methods through different descriptors. Matching callee
shapes allow exactly their own compiler relocation fields and require
compatible CFI including any LSDA. These comparisons confer no raw
callee credit. The wrappers have no LSDA. Each 20-byte FDE uses the
compiler CIE and call-frame program in a locally bracketed gap in
CIE `0xca6ed8` order. Sixteen gaps fit exactly, including four pairs.
The header row uses the sorted PC rank and predicted FDE address.

## Rejection tests and limits

[Controls](controls.json) reject all 200 alternative placements, all 928
individual text-bit flips and a low-bit flip at each of 560 unwind and
header bytes. The old masks admit all 640 field-bit flips and all 200
wrong placements. They reject changes to opcode bits. The results concern
these short linked sections, using a particular captured layout and
disjoint references from that layout. Whole-program linking, unrelated
callees, unique source provenance and end-to-end behavior remain outside
this test. No captured execution or public network access was used.
