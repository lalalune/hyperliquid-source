# RE-002 #11364 · Foundation report writers and their callers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope is [Foundation #3906](https://github.com/lalalune/hyperliquid-source/issues/3906).
Non-UI, offline comparison on main `c5f3b86b74d`.

## Result

All 32 JSON line writers and eight caller instances have exact compiler
unwind records, including 40 exception tables. They span 52,567 bytes of
previously compared code. The [ledger](results.tsv) adds 40 distinct
addresses to the [provisional list](../RE-001-node115-foundation-binary-inventory/).
With this ledger excluded, 4,858 of 5,247 addresses have an exact unwind
comparison. Including it gives 4,898, leaving 349 without a verdict.
The code denominator, code matches and identity gate are unchanged.

The [earlier queries](../RE-008-i3926-query-writers/) compared frames
allowing a difference in trailing padding and saved the target's bytes.
This comparison uses the compiler's own frame in each case. It checks
the full instruction range, CFA program including padding, CIE, personality,
LSDA and type references using the address normalization in
[unwind_compare_115.py](../../../tools/unwind_compare_115.py).
The [compiler export](objects.json) retains those fields, the symbol name,
unplaced code digest and relocation list. Every digest in the ledger is
calculated from the compiler record.

## Pairing the functions

The [plan](plan.tsv) names both the build and the earlier code evidence.
The [build](build.py) uses 16 non-test variants of the original Rust
harnesses, keeping their ThinLTO settings, specialized serializers and
compiler decision filters. The probes compile independently of the node
image. The code bodies already exist in the evidence packets and are
referenced by offset and SHA-256. For example, the original account report
produced 3,606 bytes for a 3,500-byte target. The ordered batch build from
[account-state reports](../RE-007-i3916-account-state-reports/batch.py)
reproduces the complete 3,500-byte writer and its frame.

[Replay](replay.py) checks the pinned image and requires the full symbol
extent to agree with the inventory and FDE. Only the four-byte fields at
39 PC32, 745 PLT32 and 280 GOTPCREL sites are excluded during candidate
selection. For acceptance, the unplaced symbol hash, offsets, kinds and
−4 addends must agree with the earlier evidence. Substituting each
recorded destination minus the field end must reproduce every linked byte.

The two 535-byte callers at 0x2d4e080 and 0x4e3eaa0 use the same compiled
body and frame. The [copy record](../RE-001-node115-exact-copy-registration/)
already filled nine fields. Replay follows its original compiler source
and uses all eleven destinations for the second copy. Two targets change.

| Field offset | First caller | Second caller |
|---|---|---|
| 0xfd | 0x2df6940 | 0x4e507b0 |
| 0x174 | 0x25f1b40 | 0x50e6760 |

The same compiled layout can account for several linked functions. This
comparison leaves the original generic types, identity of callees and data,
absolute frame positions, ownership review and whole-image identity open.

## Reproduce

Run from the repository root with Rust 1.95.0, Python and the locked
dependencies in the local Cargo cache. Use a fresh output directory.
The full build retains just the relevant object files from each link.
Neither the captured node nor the report programs run.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-reports
python3 -B "$p/build.py" work/foundation-report-objects
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_report_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records the object comparison and tests.
Controls change a function bound, a symbol digest, a relocation, a ledger
row, CFA padding and an exception table, including recomputed frame digests.
