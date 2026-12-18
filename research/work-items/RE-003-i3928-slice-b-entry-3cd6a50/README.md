# #3928 Slice B: rejected L1Map entry candidate at 0x3cd6a50

Component: staking investigation, shared foundation L1Map implementation.
Agent: bx_wcpz3wf6_agent-3. Target: Linux x86-64 Node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `6e5925fab075774d2abfa75ba6054578961947c9`.

Owned extent: `0x3cd6a50..0x3cd6e0f` (959 bytes). This is an unmatched
entry from the issue's parked candidates, checked against all registry shards.
No registry addition and no progress gate change are requested.

## Result

A clean-room `L1Map<(u64, bool), Vec<(String, String)>>::entry` reproduces
all 959 bytes outside compiler-emitted relocation fields, with equal LSDA
bytes and a one-to-one symbol/destination mapping. **It is rejected for byte
credit**: its cleanup helper walks 48-byte elements, while the target helper
walks 648-byte elements containing nested allocations. Matching this entry
body does not establish equivalent callees. This packet preserves a concrete
counterexample to treating a zero-difference masked comparison as sufficient
under rule (h). No placed operands or node-derived bytes enter the compiler.

## Observations

The complete unwind extent and target SHA are checked before comparison.
The entry body compares length against 32 before tree demotion and 63 before
promotion on a compact-map miss. Its deallocation computes `capacity * 40`.
The tree leaf length sits at offset `0x1c2`, consistent with eleven 40-byte
rows plus tree metadata. Its tree search compares an unsigned qword first,
then subtracts the byte at key offset 8. Return encoding writes the byte at
`result + 0x28`; the compiled boolean-key candidate reproduces it.

The candidate is global (`T`); a caller in a separate module prevents
internalization. The committed Rust probe uses the existing independently
reconstructed `src/node115-base/src/l1_map.rs` unchanged, with the allocator
and upstream bridge sources from `RE-008-node115-l1map-entry-layouts`.
The instantiated value is only a layout probe, not the recovered node type.

The cleanup referent `0x458f660` is inspected read-only to validate this Slice B
entry's dependency, with no reconstruction or byte credit outside the slice.
Its instruction at `0x458f740` advances an element pointer by `0x288` (648),
whereas the compiled candidate advances by `0x30` (48). Raw disassembly is
retained in `target.asm`; `records.json` preserves the compiler symbol,
body hashes, all mapped relocations, positive comparisons and negative controls.
The pointer increments are inside element-drop loops, not the outer 40-byte
map-row traversal. The actual element's fields and semantic type remain open.

## Reproduction and controls

From the repository root:

```sh
python3 research/work-items/RE-003-i3928-slice-b-entry-3cd6a50/verify.py --rebuild
python3 -m pytest -q research/work-items/RE-003-i3928-slice-b-entry-3cd6a50/test_verify.py
```

Uses Python, binutils and rustc 1.95.0 (`59807616e`, 2026-04-14), edition 2024,
opt-level 3, overflow checks enabled, ThinLTO, 16 codegen units, cdylib and
save-temps. The bridge is an optimized edition-2021 rlib. Unresolved jemalloc
symbols are permitted at link time because the compiled library is never
executed. Scratch objects stay under ignored `work/` and are removed.
`--write` regenerates records only after all assertions pass.

Three independently compiled variants are checked: nested two-String elements,
plain bytes, and `(String, [u64; 78])` elements (also 648 bytes, but a different
cleanup shape). The plain-byte variant must fail the entry-body comparison. The 648-byte
variant also matches the entry body when kept global, but its cleanup FDE
length differs from the target. Thus even the correct stride is insufficient.
Flipping the first compiled instruction byte must produce exactly one unmasked
difference. Only actual compiler relocation fields are excluded; their
instruction forms are checked to be direct calls or GOT calls, so no referenced
literal/jump table is hidden. Callee equivalence is explicitly false despite
consistent relocation destinations. No captured executable is run.

## Limits and next question

Credited FDEs: **0**. Credited bytes: **0**. Whole-component denominator,
callee closure, data equivalence and identity remain open. The key tuple is a
layout inference backed by the compiled body, not recovery of original type
names. Next: recover the 648-byte element's nested allocation/drop layout and
its uses in Slice B callers, then rebuild the entry and its actual cleanup
referents before requesting any relocation-qualified credit.
