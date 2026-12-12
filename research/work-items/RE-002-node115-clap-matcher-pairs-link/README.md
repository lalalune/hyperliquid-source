# RE-002 · clap parser and matcher pairs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct five [registered](windows.json) sections including
the two add_val_to_arg and two needs_more_vals monomorphizations.
[Source sections](source-code.bin) in the [clap build](../RE-002-node115-clap-usage-link/README.md)
have 2,373 equal bytes. The [linked sections](linked-code.bin)
match all 2,515 bytes without a mask.

## Independent evidence

* Exclude all five FDEs from the reference reader. Two disjoint
  users distinguish the add_val_to_arg symbols. The two leaf
  needs_more_vals sections have identical compiler field vectors.
  An independent parse_opt call identifies one leaf. Only one
  other matching leaf remains.
* The two intervening add_single_val_to_arg FDEs at 0x1636080
  and 0x1636270 each call one leaf. These disjoint references
  establish which middle helper each of six outer calls needs.
  These helpers and parse_opt supply placement evidence only.
  Leave their bodies outside coverage.
* The remaining fields use 1,088 disjoint sites in 154 FDEs,
  four compiler section placements, eight references to unique
  source Location records and one bounded merged string. The
  last string has 17 occurrences, but only one starts after a
  null terminator. An independent user distinguishes one adapter
  name. Record both names for its shared compiler section.

## Verification

[Replay](rebuild.py) applies 19 GOTPCREL, ten PC32 and ten PLT32
fields. Perturbing each by eight fails in 42 bytes combined.
All 22 alternative placements fail in 50 bytes combined.
All one-byte shifts fail. Check unwind profiles including
24 LSDA bytes in the [report](linked-comparison.json).

```sh
p=research/work-items/RE-002-node115-clap-matcher-pairs-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified identities and hashes against a1b5a7fa6, all fields,
reference groups and disjointness. The six Wave 5 tests passed.
No captured executable was run.
