# RE-001 #3929: replay after registry promotion

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only; no captured executable was run.

## Observed blocker

On base `fb902e17b6a05d0b0f6a9669987d044804705360`, in the authorized Linux
checkout, this command ran four tests with one failure and no skips:

```
python3 -B -m unittest discover -s tests -p test_foundation_rmp_result_drop_variants_115.py -v
```

`test_recompare_bindings_and_negative_control` failed at the pointer assertion:
`['records', 30, 'relocations'] != ['records', 2, 'relocations']`.
Window `node115-rmpresult-variant-187da00` still covers ELF VAs
`0x187da00..0x187da4c`, but its active evidence is record 30 of
`RE-001-i3906-foundation-relocations-wave3/comparison.json`. The original record
2 remains in this packet and in the registry's `prior_candidate`.
Twenty-four of this packet's 56 windows have that promotion; the other 32
retain their original evidence. The original test conflated the current
registry's pointer with the historical packet's record index, blocking replay
before the original comparison and binding checks could finish.

## Repair and target observations

The scoped test now follows retained candidates, checks each candidate against
its own hash-pinned evidence and source, and requires the terminal candidate to
reference the exact original record and compiled body. For every candidate it
checks window identity, target digest, complete extent, source offset/body hash,
record ownership, relocation-qualified comparison and recorded raw-equal count.
The original canonical, GOT-binding, relocation-destination, complete-FDE and
jump-table tests are retained.

All original 56 windows (4,256 bytes; 3,458 raw-equal bytes) replay against #115.
The active candidates replay with 3,616 raw-equal bytes over those same windows.
This rechecks existing promoted evidence; it does not regenerate or independently
establish the promotion algorithm's witness derivation. No bytes, evidence
records, registry entries, historical results or expected counts were changed.

Negative controls flip every byte outside each candidate's relocation mask,
including newly resolved operand bytes in promoted candidates. Every such
mutation fails relocation qualification. Per-window controls also reject a
pointer to the next record, a source offset increment and a changed source body
hash. The existing historical mutation control remains in place.

## Validation

Python 3.12.3 on Linux x86-64. `make doctor`: analysis ready; rustc 1.95.0 and
binutils 2.42 present; exact rebuild not ready and Ghidra unavailable. Existing
node-115 unwind and FDE indexes were present, so neither was regenerated.

The same unittest command after the repair passes all five tests, no skips
(3.147 seconds on the first repaired run). `make verify` authenticates #115 and
imports and validates packet manifests. `git diff --check` passes.

Full-suite, catalogue and integration validation remain with the coordinator.
No compiler rebuild, runtime equivalence or progress-gate claim is made. Original
Ok-payload identities and callee ownership remain unresolved as documented in
README.md.
