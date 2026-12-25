# RE-004 #3908 — unsigned spot exclusion descent before map lookup

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `440ee96ffbb1aede7507657cac83669ffecafd4c`.
Independent Rust reconstruction and comparison to retained static fixtures.
No captured execution.

## Reproduce

From repository root on Linux x86-64 with Rust 1.95.0, Python 3.12.3 and
Capstone 5.0.7, run

```sh
p=research/work-items/RE-004-node115-order-band-source
t=$p/spot-exclusion-descent
sha256sum -c "$t/MANIFEST.sha256"
sha256sum -c "$p/spot-row-probes/MANIFEST.sha256"
bash "$t/check.sh"
```

The script reuses the previous packet's static verifier, checks the complete
gate FDE against the authenticated ELF and prints the relevant VA slice
from parent records.json. It runs locked offline debug and release tests,
Clippy, fmt and a standalone comparison linked against the release rlib.
result.log retains the raw output and toolchain. The crate lock is unchanged.

## Evidence and implementation

The earlier RE-004-order-band-gates-115 packet identified the layout and
retained chain-runs.tsv. The Rust gate previously needed flattened exclusions.
src/node115-spot-price-band/packed.rs now accepts Exclusions::Tree with
opaque addresses resolved to borrowed node bytes, or Exclusions::Flat.
The previous packed tests select Flat explicitly. The parent logical API
remains unchanged.

Within [0x3c0f840,0x3c0fb01), the gate reads root and height from +0x210
and +0x218. Null root jumps past the walk. At 0x3c0f87f the unsigned length
comes from +0x62. The index starts at -1, so the +0x10 indexed comparison
first reads +8. SETA followed by SBB gives 1 for unsigned greater, zero for
equal and 255 for less. Equality jumps to the 0x195 store at 0x3c0fabe.
After a smaller key or exhaustion, subtracting one from zero height takes
the borrow branch to the first map. Otherwise 0x3c0f8d9 follows the edge
at +0x68+8*i, including i equal to length. No calls in this slice.

## Results and limits

chain.rs reconstructs the nine synthetic tree layouts and selected input
rows described by tools/order_band_gates_115.py. Expected status and active
payload come directly from the 260 of 1,349 retained rows with neither
map in multi-entry mode. This excludes all stubbed finder outcomes.
The first 1,323 grid rows use b=1000, the remaining cases b=100, all p=0.5.
Opaque IDs replace addresses and unused row bytes are zero. All 260 matched
including 108 band refusals with exact active payload, 11 cap refusals,
121 status 0x195 and 20 admissions. The separate tree test checks the
eleventh key, final edge, high bit, null root, null child, truncated length
and child, and excess count. Seven integration tests passed per profile.

Eleven keys is a physical bound inferred from field spacing. InvalidTree
is a safe snapshot error for missing bytes or impossible depth. It makes
no claim about native handling of malformed pointers. Assume unique node
addresses and ordered keys. No new machine-code comparison, masks, window
registration, full gate or live behavior claim. Next connect both precomputed
hash inputs to the eight-byte write at 0x471733b.
