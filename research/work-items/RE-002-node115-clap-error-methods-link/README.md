# RE-002 · clap error constructors and drop aliases

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct six [registered sections](windows.json), including
the PosBuilder methods, error constructors and Valued drop.
[Fresh and archived compiler bytes](source-code.bin) from the
[clap build](../RE-002-node115-clap-usage-link/README.md)
have 6,079 equal bytes. The [linked sections](linked-code.bin)
match all 6,706 bytes without a mask.

## Independent placements

* Exclude all six measured FDEs from the reference reader.
  Recompute [ordered compiler groups](../RE-002-node115-clap-drop-runs-link/README.md).
  A 124-byte FDE between sections 104 and 113 matches the
  compiler Vec&lt;String&gt; drop in section 109, placing three calls.
  Resolve 109 fields from 1,350 other sites in 152 FDEs, 14 by
  compiler section and 32 using ordered data or format literals.
  Check 208 bytes of structured data, including all RELATIVE
  pointer locations, source paths and the table constant.
* The six compiler copies of Valued drop have identical source
  bytes. Section 104 in codegen unit 09 uses one Rc::drop_slow
  symbol for all four calls. Two symbol names share its helper
  section 117, and disjoint references identify separate slots
  at 0x64e1d10 and 0x64e1d18 for the same destination 0x1660100.
  Five peer copies preserve the same alternating references.
  Use the complete compiler section 136 and its relocation vector.
  Verify peer agreement before comparing any measured target.
  Keep the local folded form as a negative control. It differs
  at offsets 78 and 233, recorded in the [report](linked-comparison.json).
  This establishes the linked bytes without identifying the
  exact original codegen unit.

## Verification

[Replay](rebuild.py) applies 91 GOTPCREL, 47 PC32 and 20 PLT32
fields. Perturbing each by eight fails in 163 bytes combined.
All 25 alternative bindings fail, differing in 80 bytes combined.
All one-byte shifts fail. Check unwind profiles including
360 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-error-methods-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified identities and hashes against a1b5a7fa6, all fields,
reference groups and disjointness. The six Wave 5 tests passed.
No captured executable was run.
