# RE-002 · clap help output and compiler constants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the [registered](windows.json) write_bin_name,
_write_parser_help, ASCII equality and hash table sections.
[Fresh and archived compiler bytes](source-code.bin) from
the [clap build](../RE-002-node115-clap-usage-link/README.md)
have 10,278 equal bytes. The [linked sections](linked-code.bin)
match all 11,161 bytes without a mask.

## Separate helper evidence

The reference reader rejects every measured FDE. Five helper
sections have a unique 48- or 96-byte prefix outside compiler
fields in this region. Four write_args roles precede write_all_args.
Two have distinct prefixes. The first includes a named is_set GOT
load. The compiler assigns the same symbol to just one other role.
Among the two intervening unassigned FDEs, only one loads that slot.
This distinguishes sections 17 and 20. Check the full aligned chain
of thirteen neighboring FDEs including the callers.

These are address inferences. All seven helper bodies differ,
including five with different lengths. Compiler sections 17 and
20 already differ at offsets 13 and 11. Preserve source and target
hashes, sizes and first residuals in the [report](linked-comparison.json).
These bodies receive no matching credit. Twelve alternative helper
placements all fail, differing in 24 bytes combined.

## Data and verification

* Resolve 107 fields from 1,443 other sites in 161 FDEs, 41 by
  compiler or local section, nine by the helper evidence above,
  23 by unique GOT slot and one by the
  [named native allocator](../RE-002-node115-native-libs-wave3-tls-census/README.md).
* Check 456 bytes of ordered data including RELATIVE pointer
  positions and source paths, a unique literal group and
  independently merged format strings. Derive the 11-entry
  jump table from its compiler addends. The aligned 16-byte
  constants each have one position between the unique merged
  format string and the independently referenced help constant.
  Reject 256 duplicate constants and 24 local section alternatives.
* [Replay](rebuild.py) applies 102 PC32, 92 GOTPCREL and 43 PLT32
  fields before comparing any caller. Perturbing each by eight
  fails in 242 bytes combined. All one-byte shifts fail. Check
  unwind profiles including 420 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-help-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified the identities and hashes against a1b5a7fa6, all fields,
reference groups and disjointness. The six Wave 5 tests passed.
No captured executable was run.
