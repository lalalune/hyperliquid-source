# RE-001 #3906: nested-map occupied removal, complete parent placement

Foundation allocation; Rust alloc dependency, not new first-party coverage.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference snapshot: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
No gate changes, original-type claim, or whole-node identity claim.

## New result and overlap

The current focused catalogue records retain five relocation fields in
`node115-rsc-51f4fe0` and one in `node115-rsc-51f50f0`. Their previously placed
bodies have respectively 247/267 and 263/267 equal bytes. A fresh build of the
existing MIT nearhit Rust harness closes both parents at **534/534 bytes**,
without masks after relocation placement. The wholly unplaced compiler bodies
start at 227/267 equal bytes each. No assembly, byte transplantation, clipping,
padding, source edits or archived compiler objects enter this replay.

| Complete ELF VA interval | Result | Status |
|---|---|---|
| 0x51f4fe0..0x51f50eb | 267/267 after ten genuine compiler fields | New parent operand closure |
| 0x51f50f0..0x51f51fb | 267/267 after ten genuine compiler fields | New parent operand closure |
| 0x4d37400..0x4d3770f | 775/783 unplaced; all non-field bytes equal | Supporting actual tracking callee |
| 0x4d32190..0x4d3249f | 775/783 unplaced; all non-field bytes equal | Supporting actual tracking callee |
| 0x51ba0c0..0x51ba16b | 164/171 unplaced; all non-field bytes equal | Supporting actual cleanup callee |

The two tracking destinations differ. The prior peer record's proposed first
callee does not establish the second parent's call: its actual +32 field
resolves to 0x4d32190, not 0x4d37400. Both complete callee bodies match the
**actual same-build symbol** named by the parent's relocation, outside that
callee's own fields. This is a layout-compatible compiler witness, not one
unique globally linked symbol assignment. The helpers were already registered
and add no coverage here. Existing peer removal, collection, iterator, borrowed
sorting, reserved margin tiers and 0x3eca790 work are untouched.

## Evidence and assumptions

`inputs.json` pins precise registry records, the empty seed record, ownership
allocation, twelve required existing harness source/manifest/lock files and
two unchanged ELF parser files. It does not pin a mutable whole catalogue or
registry. The std-only value witness is
`Result<VecDeque<(((Key20,),), [u64;9])>, BTreeMap<((Key20,),), [u64;9]>>` inside
`BTreeMap<Key20, Value>`. Nested tuples and enum variants are compiler layout
witnesses; original private names and invariants remain unknown. The existing
harness uses the locked tikv-jemallocator 0.6.0 dependency. Its twelve files
are all retained because the four-library ThinLTO build supplies the measured
codegen context; no production crate is modified or copied.

`observations.json` retains original target and compiler bytes, SHA-256 values,
complete FDE records, local branch edges, actual relocation types/addends/symbols,
and original target addresses. Boundaries are corroborated by complete compiler
STT_FUNC extents, full instruction decoding and closed local branch targets.
The two incoming E8 sites are found statically in .text and confirmed by
instruction decoding from their enclosing FDE starts. This excludes indirect
and tail-call census claims. Addresses use original ELF VAs; fde_offset is relative to .eh_frame.

Observed parent ABI: RDI is a 56-byte return destination and RSI addresses
the occupied entry. After the tracking call, the parent decrements the map
length at +0x10. A reported root collapse loads the child at node +0x248,
clears its parent link at +0x160, and frees the old root with size 0x2a8.
These observations corroborate the emitted standard-library operation; they
do not recover the surrounding private map ABI.

The +201/+223 Location objects match exact compiler paths, lengths, line and
column, after resolving their actual ELF relative pointer relocations. The
33-byte assertion literal also matches exactly. Four GOT endpoints and the
_Unwind_Resume import/PLT are checked separately. These checks do not establish
the complete allocator/panic implementations. Tracking and cleanup children
remain relocation-qualified; their deeper calls, data and exception metadata
are explicitly outside the 534-byte parent result. No compiler FDE/LSDA
identity or original executable layout prediction is claimed.

An exploratory data check initially rejected the raw zero pointer in the PIE
Location object. Resolving its R_X86_64_RELATIVE relocation produced the exact
compiler path; the equality check remains enabled. The attempted shared first
callee binding likewise failed for the second parent, and its distinct actual
callee is now checked. No negative result was treated as success.

## Replay and controls

From repository root, with Linux x86-64, cached locked dependencies,
Rust 1.95.0 / LLVM 22.1.2, Python 3, pyelftools and Capstone:

```sh
python3 -B research/work-items/RE-001-i3906-foundation-rebuild-nested-remove/replay.py
```

No arguments. Replay verifies MANIFEST.sha256 and source identities, makes a
fresh offline locked build with at most two jobs, checks every parent byte
using fixed recorded destination bindings, and runs two freshly compiled Rust
boundary tests. Build products are temporary under work/. Neither the probe
executable nor any captured executable is run. The fresh tests exercise empty
results, unsigned extremes, replacement, nested deque/map values, ascending
and descending removals at 1/2/10/11/12/31/32/33/121/255 rows, including root
collapse. They test the layout witness, not the captured runtime.

All 534 parent byte corruptions reject, including 80 operand bytes which still
pass the qualified comparison but fail the unmasked placed comparison. Every
supporting non-field byte corruption rejects its qualified comparison; helper
operand mutations remain explicitly unvalidated. Each complete body also has
four shortened/extended input controls and an interior-entry rejection.
No controls are disabled. Exact repeat/isolated-path results and repository
checks are recorded in validation.log. Full suite/catalogue are coordinator-owned.

New checker, tests and documentation: MIT. Reused MIT harness and compiler
output retain their existing terms; Rust sysroot is MIT OR Apache-2.0.
Next: validate recursive tracking operands and exception metadata before
claiming a closed removal call graph.
