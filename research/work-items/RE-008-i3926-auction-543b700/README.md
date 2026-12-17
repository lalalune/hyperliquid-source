# RE-008 #3926 — Gas auction change in a consensus vote

Component consensus. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4c33ea3479 and the sibling RE-008-i3926-global-vote-53b2db0.
Which tag carries the parameters in the second field of VoteGlobalAction F?

## Evidence

All addresses are ELF VAs, bounds from .eh_frame with exclusive ends.
The sibling packet traces the qst/vts vote writers to the two parents.
Here their E8 sites resolve to the following SerializeTupleVariant fields.
The compiler names and the F arm are model interpretations. The opcodes,
literals and branch directions are observations.

| Parent | Call | Field FDE | Parameter tail jump |
| --- | --- | --- | --- |
| 0x53b2db0 | 0x53b4410 | 0x543bdd0..0x543bea4 | 0x543be57 → 0x53a80b0 |
| 0x53b52a0 | 0x53b6900 | 0x543b700..0x543b8be | 0x543b7a9 → 0x53a87b0 |

The vector writer compares the first input dword with 2 at 0x543b705.
Equality emits a MessagePack one-byte string, a1 44. The other path emits
a map of one, 81 a1 45, then passes the input pointer to the parameter
writer. The stores at 0x543b732 and 0x543b790 distinguish D from E.
The buffered test at 0x543bddf selects the same strings via 0x9249ed and
0x9249ee. Calls at 0x543bdfd and 0x543be3a go to write_str. The non-unit
path first calls write_map_len(1) at 0x543be1c. Five vector growth sites
call 0x5963a10. See census.json for each operand and helper comparison.

## Implementation and comparison

The existing serialization model has D with parameters and E without.
auction.patch tests D as the unit variant and E(GasAuctionParams) in a
scratch copy. The field order and numeric niches come from the existing
GasAuctionParams model, supported by the previously registered action-wire
writers at both tail destinations. This test addresses the observed vote
path only. No change to shared serialization or decoding code.

An independent result on main (fda266cdb2, RE-010-node115-gas-auction-change)
finds D and E(params) through Content writers including 0x53afea0. Its
newtype wrappers carry extra type information absent from this MessagePack
comparison. GasAuctionParams here is a layout and wire model only. The
Content sites and their parameter writers receive no credit here.

build.sh stages the locked RE-010-i3912-direct-action-serializers harness,
the parent model patch and the local enum change. main.rs retains a Vec
reserve reference to affect ThinLTO inlining. Using the parent's original
rmp 0.8.15 harness without that reference gave a 393-byte vector field.
The reserve reference and corrected tags reproduced both fields there,
but the original parameter type gave 967 vs 959 vector bytes. The recorded
build uses rmp 0.8.14 and the other parameter type. These are reproduction
settings, not a claim about the original compiler command.

Both 9,445-byte parent symbols match the parent's unlinked body. Follow
their actual PLT32 references at +5729 and distinguish them by the sizes
of the called field symbols. The parent checker validates the tables,
literals and direct call targets again. The vector parent's qualifying
same-build helper symbols rise from 20 to 70 of 75 and the buffered
parent's from 23 to 24 of 75. These counts include shared targets and
do not represent new windows. The remaining 5 and 51 have different
extents. The vector parameter writer matches outside relocation fields
in this build. The buffered one is 740 vs 958 bytes. The actual linked
reserve, string and map helper extents also differ from local builds.

Two distinct field FDEs, two full Rust STT_FUNC bodies. Zero raw-equal
windows, 618/658 raw bytes equal and 610/610 equal outside twelve four-byte
PC32 or PLT32 fields. No other masks. Placing those fields at the observed
destinations reproduces both bodies. The addresses are conditional inputs,
not predictions of a final link. Both windows are rmp-serde 1.3.0 generic
implementations attributed to vendored-crates, consistent with the adjacent
0x543bb50. No additional first-party coverage or gate change.

## Registration overlap

Main commit 6ab0f3ee05 already registers both windows in
dep-vendored-crates-p12-state.json. The two target extents and both
target and unlinked source hashes agree. Keep those registrations.
This packet independently checks the D/E interpretation through the
two parent relocations and reversed-tag controls. It adds zero windows.

## Reproduce

From repository root on Linux x86-64. Rust 1.95.0, LLVM 22.1.2, ThinLTO,
16 CGUs, opt-level 3, overflow checks, Python 3.12.3 and Capstone 5.0.7.
Use fresh directories in work. The captured binary is read only as data.

```sh
d=research/work-items/RE-008-i3926-auction-543b700
for n in 1 2; do
    bash "$d/build.sh" "work/gas14$n"
    python3 -B "$d/census.py" "work/gas14$n"
done
bash "$d/build.sh" work/gas14control control
python3 -B "$d/census.py" work/gas14control --control
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

offline.log records both rebuilds and the reversed-tag control. Reversing
the variants produces 218 vs 212 buffered bytes and exchanges the two
immediates at +53 and +147 of the vector body. Each comparison rejects
truncation, a low-bit mutation at every unmasked byte and a one-byte
destination shift per field. Actual Rust type names, decode compatibility,
full dependency linkage, other data, vtables, CFI, LSDA and whole-component
identity remain open. Next isolate the buffered parameter helper's inlining
by comparing the CGU placement used for 0x53a80b0 in the direct serializers.

## Catalogue blocker on 7938d3865f

After reconciling the two registrations, make catalogue stopped at
tools/byte_progress.py with "Relocation record belongs to another window".
The 22 windows of dep-revm-lazy-opcodes.json introduced by 11194f15c0
identify their compiled bytes via one of 13 models in the pinned
records.json. For example, 0x29996d0 references model 0 at source
offset 0 with length 29. The checker expected the source offset and
hash on the individual record, preventing regeneration for RE-008.

The loader now resolves an indirect model when both direct fields
are absent, checks index, length, target digest and identical relocations,
then checks the same source digest, offset and target bounds as before.
No imported data or existing model registrations were edited.
Run python3 tests/test_byte_progress_shared_model.py for the real
record and ten corrupted copies, then make catalogue and make verify
catalogue-check. All ten mutations were rejected and regeneration
completed on the rebased series.
