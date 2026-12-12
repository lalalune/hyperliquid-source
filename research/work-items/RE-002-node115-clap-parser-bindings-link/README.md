# RE-002 · clap parser and native bindings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct eight [registered](windows.json) parser, string,
I/O and lazy initialization functions. The [source sections](source-code.bin)
from the [clap build](../RE-002-node115-clap-usage-link/README.md)
have 9,527 equal bytes. The [linked sections](linked-code.bin)
match all 10,102 bytes without a mask.

## Independent references

* Exclude all eight measured FDEs from the reference reader.
  Recompute [ordered compiler groups](../RE-002-node115-clap-drop-runs-link/README.md).
  Resolve 97 fields from 1,516 other sites in 164 FDEs,
  17 by compiler section or local order and two by unique GOT
  referent. Twenty-five further fields use source data including
  a merged string and a unique osstringext.rs Location. Check
  1,258 bytes including source paths and pointer locations.
* Nine fields use independent identities in the [standard
  library](../RE-002-node115-std-census/README.md),
  [ThinLTO](../RE-002-node115-thinlto-std-vendor-census/README.md)
  and [float](../RE-002-node115-std-float-link/README.md)
  packets or the ELF syscall GLOB_DAT import. Check each
  referent's target digest. No additional helper coverage is
  assigned. The syscall import uses dynamic symbol 43.
* RawVec&lt;OsString&gt;::grow_one is an alias at 0x5c8b150.
  Three slots point there. Independent ArgMatcher entry and
  handle_self_overrides references identify the two adjacent
  slots bracketing 0x64e1df0. This fixes the selected slot
  before comparison. Keep the alternatives in the
  [report](linked-comparison.json).

## Verification

[Replay](rebuild.py) applies 90 GOTPCREL, 35 PC32 and 25 PLT32
fields. Perturbing each by eight fails in 153 bytes combined.
Nine alternative bindings fail in 25 bytes combined. All one-byte
shifts fail. Check unwind profiles including 356 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-parser-bindings-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified identities and hashes against a1b5a7fa6, all fields,
reference groups and disjointness. The six Wave 5 tests passed.
No captured executable was run.

## Census verification

Replay of the original Wave 13 census stopped at 0x1671e70 with
`overlaps occupied windows`. Its scanner ignored its own registry
entries but read the newly linked record for that same 83-byte
function as a competing claim. The scanner now applies the existing
pinned-placement check to Wave 13. Only the exact evidence path,
ID, extent and digest of that registered placement can be recognized.
Unrelated records and altered files still count as occupied. The
original census data and source archive are unchanged.
