# RE-002 · clap Format Display adapters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Identify [three new vendor functions](windows.json) from the
[locked clap build](../RE-002-node115-clap-usage-link/README.md).
All three have the same [compiler bytes](source-code.bin), giving
195 matching bytes before relocation. All 225 [linked bytes](linked-code.bin)
match unmasked.

## Independent placement

* Five 75-byte FDEs have the same instruction pattern. A separate
  Help::write_arg at 0x1648390 references three of them by symbol
  in the source. Verify its unique 3,369-byte interval at offsets
  3089 through 6458 exclusive using 73 compiler relocation fields.
  Four of those fields identify the measured entries. Two entries
  also have 27 references from other complete compiler matches.
  This helper is 22 bytes longer than the source and earns no
  credit. See the [report](linked-comparison.json) for the
  complete interval and both body hashes.
* One adapter needs a unique 25-byte Display method. Two need
  equal-shaped 26-byte methods. Only 0x1666c60 sits alongside two
  distinct Display specializations and ArgMatcher::add_val_to from
  the same compiler unit. Test both orders of those neighbors.
  The other 26-byte method is at 0x165dd90. The association of the
  duplicate names with these placements remains inferred.
* Verify the two-byte format literal at the address used by a
  disjoint method. Six fields use 17 sites in seven separate FDEs.
  Keep 0x165ba90 and 0x165bae0 outside this measurement.

## Verification

[Replay](rebuild.py) applies six PC32 and three GOTPCREL fields
before reading the measured methods. All nine perturbations by
eight fail, as do all three one-byte shifts. The six cross-method
Display substitutions fail with ten combined differences.

```sh
p=research/work-items/RE-002-node115-clap-format-shims-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced all hashes. Separate checks verified
source and target intervals, field placement and disjointness.
Registry checks accepted identical reintegration and rejected
conflicts in ID, start and digest. Six Wave 5 tests passed.
No captured executable was run.
