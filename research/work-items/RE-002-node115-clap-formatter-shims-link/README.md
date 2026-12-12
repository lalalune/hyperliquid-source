# RE-002 · clap formatting and drop adapters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct 21 [new windows](windows.json) from the
[locked clap build](../RE-002-node115-clap-usage-link/README.md).
The 13 rust-core FDEs cover 289 bytes. Eight rust-alloc FDEs
cover 1,410. The [compiler sections](source-code.bin) match
1,620 bytes before linking. All 1,699 [linked bytes](linked-code.bin)
match without a mask.

## Independent evidence

Every start and end agrees with a complete compiler section and
the parsed FDE. Require disjoint compiler matches on both sides
of each aligned group. The [report](linked-comparison.json)
records neighboring bodies, compatible aliases and unwind profiles.
The seven source hashes recur in distinct FDEs. Preserve equivalent
symbol names when the exact original specialization is ambiguous.

* Five String write_char calls, six short drop adapters, five
  Display methods and one output drop use 536 disjoint references
  in 123 FDEs. Every source alias for each of these 17 methods
  has the same complete compiler fields and source bytes.
* The four Debug methods reference different copies of Error.
  Associate each with its unit through a unique subsequent compiler
  method. Derive the literal addresses from adjacent compiler
  payloads via 14 independent sites. Verify every byte of the
  associated literal runs. None of the measured code participates
  in this reference search.

## Verification

[Replay](rebuild.py) applies 11 GOTPCREL, six PLT32 and four PC32
fields before reading the measured sections. Perturbing each by
eight fails in 22 bytes combined. All 29 same-kind substitutions
fail in 66 bytes combined. All 21 shifts fail.

```sh
p=research/work-items/RE-002-node115-clap-formatter-shims-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the hashes. The replay checks every
interval against the registry, permitting identical reintegration.
All 21 were absent in f67be43f5. Synthetic overlapping starts,
changed IDs and changed digests failed. Separate checks verified
all fields, disjointness and hashes. All six Wave 5 tests passed.
No captured executable was run.
