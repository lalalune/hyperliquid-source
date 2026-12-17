# RE-002 · Rust demangler literal and closure order

The independent [linked report](linked-comparison.json) covers
6,826 bytes across 21 complete FDEs in Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One additional 895-byte body required 24 [finite trials](finite-comparison.json).

| Original census | FDEs | Raw equal before | After | Placement |
|---|---:|---:|---:|---|
| ThinLTO rust-std | 19 | 5,833 | 6,350 | independent |
| Wave 20 B rust-std | 2 | 433 | 476 | independent |
| ThinLTO rust-std | 1 | 799 | 895 | finite |

## Inputs and scope

Use the collections harness at `1be086991fa0c2cfed7c72961074473ba3140f56`
with Rust 1.95.0 release ThinLTO and saved temporaries. The compiler's
89,808-byte rustc_demangle object has SHA-256
`31e22757b2611a0bc43eb8451d5130c59240a21af4e751010cb392e51a89f1b8`.
Require every relevant complete object body and field shape to match
the earlier ThinLTO census. Its [prior link report](../RE-002-node115-sysroot-thin-link/linked-comparison.json)
deferred 31 demangler callers. Of these, 20 now have exact full
placements, two remain separate witnesses, and nine still lack
sufficient evidence for jump tables, other data or helpers.

Two Wave 20 B sections from `89c90ff4a905403e50b34e2b739516c263c65c4d`
have identical unlinked bytes and geometry. In the compiler object,
function sections 5 and 7 fall between two registered neighbors, at
0x5c47e09 and 0x5c4805b. Both sections align to one byte. Advancing
by their lengths independently places print_backref for print_path
at 0x5c47e7f and print_backref for print_const at 0x5c47f6d. Preserve
the original IDs and record both assigned symbols. This distinguishes
the call targets despite identical unlinked code.

## Address evidence and controls

[Replay](rebuild.py) concatenates the first 46 ordinary anonymous
read-only sections in object order through ordinal 82. Require
one-byte alignment and no relocations in these sections. The
resulting 271-byte string occurs exactly once within .rodata, at
0x944b1c. Its SHA-256 is
`823d9c05e06db3dc0fbddaaedaa18ead9e34a139f3944078473740b94c7205ac`.
Cumulative lengths predict even the one-byte literal locations.
Do not generalize this order to discarded or merged later sections.

The 135 independent bindings comprise 47 packed data addresses, 26
symbol or section starts, two unique four-byte payloads, six uses
of shared references and 54 other imports, anchors and data.
Check disjoint FDEs 0x5c491f4 and 0x5c4a18b against their original
source geometry outside the recorded relocation fields before
using named references in them. Require agreement between repeated
sites and verify that any known candidate set contains the shared
binding. Internal calls use only original symbol assignments and
the section order above.

Write the compiler's signed PC32, PLT32 and GOTPCREL fields into
the original zeroed operands. Compare the entire generated caller
to the target with no masks. The constant ` -> ` has 24 occurrences.
The assignment at 0x5c48e75 needs equality against the measured
caller to select one, so [finite bytes](finite-code.bin) stay
separate from [predicted bytes](linked-code.bin). Perturbing each
binding by eight bytes separately changes 173 and 31 bytes in
aggregate across the 135 independent and 17 finite negative tests.
Every control is rejected. No target operand supplies its own
prediction. No node execution, complete demangler coverage or
whole dependency equivalence is claimed.

## Replay

```sh
p=research/work-items/RE-002-node115-demangle-layout-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_negative_control_byte_mutation_breaks_qualification tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_own_crate_and_license_gates -v
```

Use `--evidence-root` for a separate Wave 20 work-items checkout
and `--deps` for a saved collections release/deps directory. Two
separate build trees produced identical JSON and raw code with
Python 3.14.10. A separate check reproduced every input digest
from the output archives by clearing only their listed fields and
verified all 22 original window identities, boundaries and hashes.
