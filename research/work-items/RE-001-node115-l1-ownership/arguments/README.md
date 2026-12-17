# RE-001 #3929 · Action error formatter inventory and outcome dispatch

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Catalogue and source reference
`862c4a7a05510618ba224eb43b805464bcd01158`. Static analysis only.

## Observations

[Closure](closure.json) links the 97 argument positions across 418
arms at 0x46ef710..0x46f312f to **26 distinct .text FDEs**. Tuples give
tag, argument index, source kind from tools/action_wire_error_display_115.py
and source value. Each of the twelve rebuilt callbacks uses a reference
spilled on the stack (sp), with the value giving byte offset in the record.
The closure recomputes the [parent graph](../README.md) across 135,313
FDEs including incoming branches, addresses taken, possible table pointers,
non-GOT slots and source locations. Eleven of the twelve have only the
Display root as an observed incoming edge. The twelfth, 0x44dbe80, also
has an address reference from the order-error formatter at 0x41c9b70.

The registry has 14 of 26, including twelve rust-core allocations and
one each in assets and risk. Its four raw and ten relocation-only flags
are inherited comparison results. Several labels misidentify the callee.
For example, four nine-byte reference thunks labelled DemangleStyle
reach four different destinations. The one at 0x41c6910 reaches the
outcome messages below. The others at 0x41c6920, 0x44dbec0 and 0x44dbf20
lead to 0x41c9b70, 0x44e5f40 and 0x5bd7df0 respectively.

## Compiled comparisons

[Two builds](comparison.json) cover all twelve remaining entries, 43
argument positions in 36 tags. The complete STT_FUNC and FDE extents
agree. Of 652 bytes, 533 agree raw and all 528 outside 31 four-byte
object relocations agree. These are 15 GOTPCREL, 14 PC32 and two PLT32,
each with addend -4. No field is placed. The object CIE bytes match.
The FDEs match excluding the CIE pointer and initial PC at offsets 4..12.
All destinations are checked against target displacements, including
GOT RELATIVE addends, and each literal against the object. The script
independently drops a relocation and flips one bit at every byte position.
Exactly the masked mutations survive byte comparison and all fail the
destination check.

* The seven 54-byte functions have only two instruction shapes. Within
  each group of five and two the mask alone accepts every cross-pair.
  The formatter operand at +15 rejects every wrong pairing. For example
  0x4228d20 reaches 0x150d0c0 via 0x64e0ae0 while 0x4228da0 reaches
  H160 Debug at 0x5bb78a0 via 0x64e0b78. Tag 128 uses both.
* The [earlier packet](../../RE-005-node115-whole-action-wire-proof/README.md)
  already compared those two, 0x4228d60, 0x41c68e0 and 0x46dd780.
  These five are independent rechecks with Formatter, actual H160 Debug
  for the vault field, and CFI. A u8 pause selector gave a 47-byte
  candidate with different register scheduling. The two-variant Status
  reproduces both branches for tags 120 and 121.
* The [scalar study](../../RE-005-node115-part-action-wire-12-proof/README.md)
  also covers 0x44dbe80, 0x44dbf30 and 0x46dd5e0. These retain
  unplaced relocation fields here. The remaining comparisons include chrono NaiveDateTime at 0x3d526f0, cancellation
  0x41c6930, leverage 0x4228de0, floating and integer wrappers 0x44dbe80,
  0x44dbf30 and 0x46dd5e0, and the f64 path at 0x46dd7b0. The latter
  branches to shortest and explicit precision at 0x167c040 and 0x167bc20.
  Helper roles come from the [prior argument study](../../RE-005-node115-action-error-arguments/README.md).
  The inner Account, Lending, Label and Digits implementations model the
  interfaces. This comparison stops at their entry points.

[Outcome](outcome.json) follows tag 403 at 0x46f0fe2, template 0x437e8e,
payload +2. A separate two-crate build matches 5/9 raw and 5/5 unmasked
bytes of 0x41c6910..0x41c6919. Its GOTPCREL at +5 names the second
compiled function. Slot 0x64ea678 resolves to **0x41cad80..0x41cae8d**,
225/269 raw and 225/225 outside eleven PC32 fields. The object supplies
ten additional table relocations. For each selector the arm is the
function start plus the object addend minus the slot offset. All ten
agree with the signed offsets relative to 0x7c6450. The comparison also
checks all ten literal contents and lengths, the adjacent order-error
slot as a negative control, and every single-byte mutation as above.
Both leaf CIEs agree. Both source FDEs have four extra DW_CFA_nop bytes
and a different length. The zero augmentation, function ranges and lack
of unwind state changes agree. No exact unwind-byte claim.

## Provisional allocation

Relative to the [expanded list](../expanded/README.md), twelve of twenty
open action-wire entries now have packet comparisons. Add the distinct
outcome implementation beyond the library thunk. This gives 3,216
candidates including library-shaped entries, 564 raw, 2,644 relocation
only and eight open. Separating the direct chrono and f64 specializations
as probable library code gives a **working proposal of 3,214** for
action-wire, 564 raw, 2,642 relocation only and eight open. Use the same
expanded member list, remove 0x3d526f0 and 0x46dd7b0 and add 0x41cad80.
The eight open VAs are in comparison.json. No second count for the
reference thunk or the five rechecks. This allocation is an inference.
Inlined newtypes could produce the same library shape. No new registry
rows or changes to gates. Runtime writer slots +24 and +32, helper
implementations, non-FDE entries and full ownership remain open.
Next resolve the order-error path via 0x41c6920 and 0x41c9b70.

## Replay

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU ar 2.42 and rustc 1.95.0 (59807616e). Cache the
two locked dependency sets with cargo +1.95.0 fetch --locked using
the manifests in build.sh if needed. build.sh builds chrono 0.4.38 and
primitive-types 0.12.2 twice offline, then uses -O and overflow checks.
Direct uses an unlinked binary crate object. Thin uses a single-unit
ThinLTO static library. outcome.py uses the latter profile with a separate
rlib. No captured code or probe is executed.

```sh
p=research/work-items/RE-001-node115-l1-ownership/arguments
bash "$p/build.sh" >work/arguments-build.log
tail -n 15 work/arguments-build.log | diff -u "$p/offline.log" -
python3 "$p/closure.py" >work/arguments-closure.log
diff -u "$p/closure.log" work/arguments-closure.log
python3 "$p/outcome.py" >work/arguments-outcome.log
diff -u "$p/outcome.log" work/arguments-outcome.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
make reproduce
```
