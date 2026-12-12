# RE-002 · clap Display calls and BTreeMap drops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct four [registered functions](windows.json) using the
[locked clap build](../RE-002-node115-clap-usage-link/README.md).
The [compiler sections](source-code.bin) match 1,001 bytes before
linking. All 1,106 [linked bytes](linked-code.bin) match unmasked.

## Independent evidence

* The compiler emits five 75-byte Format adapters with the same
  instruction pattern. Each caller needs an adapter for a specific
  Display specialization. Those specializations have different
  lengths and unique placements. The disjoint adapter references
  identify 0x165bae0 and 0x165ba90. One format string is unique.
  Five independently referenced merged strings agree on the other.
  Keep both source aliases for the shared iterator section.
* The two 206-byte map drops have identical source bytes. Identify
  them from calls in the disjoint Help methods at 0x1641950 and
  0x1645a00. Both have unique compiler prefixes. Verify call opcodes
  and context at two fixed distances from each FDE end. One helper
  has 16 additional bytes. Neither helper is credited.
* Identify the two matching 98-byte cleanup drops by their middle
  calls to distinct 271- and 849-byte sections. Neither cleanup
  is credited. Seven other bindings use compiler sections and
  16 use 1,212 independent sites in 148 FDEs. See all placements,
  unwind profiles and controls in the [report](linked-comparison.json).

## Verification

[Replay](rebuild.py) applies 14 PLT32, 11 GOTPCREL and four PC32
fields before reading any measured target bytes. Perturbing each
by eight fails in 30 bytes combined. All ten alternative
substitutions fail in 18 bytes combined. All four shifts fail.
Check unwind profiles including 128 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-display-and-btree-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced the hashes. Separate checks verified
identities and hashes against a1b5a7fa6, all fields, reference groups
and disjointness. All six Wave 5 tests passed. No captured executable
was run.
