# RE-002 · clap drop glue and its callers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct 16 [registered](windows.json) sections in clap 2.34.0,
including the App, Parser, Arg and Valued drop functions. The
[source sections](source-code.bin) from Waves 2, 5 and 20 have
12,917 equal bytes. The [linked sections](linked-code.bin)
agree on all 14,290 bytes without a mask.

## Independent placements

* Reuse the [usage build](../RE-002-node115-clap-usage-link/README.md).
  Exclude the 16 measured FDEs from the witness reader. Resolve
  268 fields using 1,127 other sites in 148 FDEs and 68 by compiler
  section. The remaining 40 depend on the selected local copy.
* Several compiler objects contribute identical drop sections.
  In particular, 16 starts share only ten distinct source hashes.
  For each of ten ordered groups, test all 16 codegen units
  across the clap region. Require exactly one unit and start
  whose aligned FDEs agree with the ordered section signatures.
  Use archived unlinked bodies at every measured address.
  Elsewhere compare outside compiler fields only for discovery.
  Eighty section positions and seven gaps are recorded in the
  [report](linked-comparison.json). Gaps constrain length only.
* Two 124-byte drops in the same group have identical source
  bytes. Six other references place Vec&lt;String&gt; first at
  0x1658910. This leaves the second section at 0x1658990 for
  Vec&lt;OsString&gt;. Each of 185 substitutions of other
  matching helper addresses fails raw equality, for 612
  differing bytes combined. No substitution selects a binding.

## Verification

[Replay](rebuild.py) constructs all sections before comparison.
Apply 240 GOTPCREL, 134 PLT32 and two PC32 fields. Perturbing
each by eight fails in 389 bytes combined. All one-byte shifts
fail. Verify unwind profiles including 996 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-drop-runs-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified IDs and sources against a1b5a7fa6, target hashes, each
relocation, reference groups and disjointness. The six Wave 5
tests passed. No captured executable was run.

## Wave 20 replay

The first census replay failed at `registered Wave-20 windows differ
from the merge plan`. Its enumerated list lacked the 12 Wave 20
placements in this comparison (8,455 bytes) and the three disjoint
[IndexMap cleanup calls](../RE-002-node115-indexmap-secondary-link/)
(615 bytes). The verifier now checks both archives and replays just
these additional entries with the original exclusions and prior
candidates intact.
