# RE-002 · Rust stable sort in clap

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct four [rust-core sections](windows.json). The 287-byte
driftsort_main and 1,937-byte drift::sort sections are existing
Wave 4 and Wave 2 IDs. The two 1,681-byte drift::sort sections
at 0x1677380 and 0x1677a20 are new, distinct FDEs. All
[source sections](source-code.bin) come from the
[clap build](../RE-002-node115-clap-usage-link/README.md).
The two archived sources agree with fresh compiler bytes.
The raw match rises from 5,468 to all 5,586 bytes in the
[linked sections](linked-code.bin).

## Address prediction

* Exclude measured target bytes and the three quicksort FDEs
  from the reference index. Two distinct BTreeMap::from_iter
  sections at 0x166b950 and 0x166baf0 use named GOT references
  to otherwise identical 276-byte driftsort_main wrappers.
  Their calls at offset 168 identify the first two drift
  sections. Neither callers nor wrappers receive credit here.
  The third section has a distinct compiler body. All six sort
  and quicksort FDEs are adjacent after 16-byte alignment.
* The GOT has three adjacent driftsort_main pointers starting at
  0x64e1e18. Their order coincides with the three drift roles.
  The next three entries point to the 2,720-, 2,720- and
  2,965-byte quicksort bodies. Compare only the nonrelocated
  spans of those bodies against the named compiler sections.
  No quicksort target operand participates in replay.
* Predict the local GOT order from first appearance in the
  three adjacent drift sections. This is a local placement
  hypothesis. The equal-shaped quicksort copies share a source
  hash. Their compiler names describe the selected roles.
  The [replay](rebuild.py) fixes all bindings before comparison.
  Reversing both same-size roles costs eight bytes. Using
  quicksort address order costs nine. Neither alternative is
  used for placement. The compiler names alone do not establish
  original build symbol identity.

## Verification

The [report](linked-comparison.json) includes 12 GOT fields
from that order, 16 fields from 1,122 disjoint sites in 156
FDEs, one compiler section and a 124-byte drop immediately
preceding the 287-byte wrapper. Apply 27 GOTPCREL and three
PLT32 fields. All 30 perturbations by eight fail in 31 bytes
combined. All 31 other individual substitutions fail in 46
bytes combined. All one-byte shifts fail. Check compiler and
target unwind profiles including 20 LSDA bytes, disjointness
against a1b5a7fa6 and live
[registry collision checks](../RE-002-node115-clap-drop-and-btree-link/README.md).

```sh
p=research/work-items/RE-002-node115-clap-drift-roles-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified each relocation, reference groups and disjointness.
The six Wave 5 tests passed. No captured executable was run.
