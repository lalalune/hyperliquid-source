# RE-002 · clap validator and error construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the three [registered](windows.json) sections
missing_required_error, validate and build_err in clap 2.34.0.
The [source sections](source-code.bin) from
[Wave 5](../RE-002-node115-rust-vendor-wave5-census/README.md)
have 28,101 equal bytes. The [linked sections](linked-code.bin)
agree on 29,613 of 29,613 bytes without a mask.

## Independent placements

* Reuse the [usage build](../RE-002-node115-clap-usage-link/README.md)
  with the embedded vendor path. Exclude all three measured FDEs
  from the witness reader. Resolve 240 fields using 1,481 other
  sites in 167 FDEs, 61 fields by compiler section, 27 by single
  GOT slot and one from the previously verified
  [sysroot panic](../RE-002-node115-sysroot-call-link/README.md).
* Find the three adjacent 248-byte tables by their references
  in another method. Check 1,008 bytes of ordered compiler data
  around them including each nonpointer byte, RELATIVE pointer
  location and source Location path. A separate literal group
  occurs once. Together these place 56 references. Four other
  constant symbols agree on one merged two-byte format string
  for three further fields. Data receives no coverage credit.
* Only one aligned sequence of eight local helper sections
  survives. A separate sequence of three places a format helper
  that had two candidate addresses. Retain both sets of
  alternatives in the [comparison](linked-comparison.json).
* Two remaining calls target Error::invalid_value. Its compiler
  neighbors invalid_utf8 and too_few_values have unique placements
  at 0x16728f0 and 0x1673110. The only intervening FDE, 0x16729c0,
  also has the predicted alignment and length of 1,870 bytes.
  This identifies the callee address. Its own source differs at
  906 bytes, including 722 outside relocation fields starting at
  offset 479. Keep that helper uncredited.

## Verification

[Replay](rebuild.py) constructs all three sections before
comparison. Apply 254 GOTPCREL, 73 PLT32 and 72 PC32 fields.
Perturbing each by eight fails in 412 bytes combined. All
one-byte shifts fail. Verify unwind profiles including 1,024
LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-validator-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified IDs, archived source and target hashes, each relocation,
reference groups and disjointness. The six Wave 5 tests passed.
No captured executable was run.
