# RE-002 · #11389 · licences of the crate releases #115 links

Target: Linux x86-64 node #115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only. Every number below is in offline.log. No window, byte or credit change.

Issue item 4 asks for versions, features and licences. Versions and features come from the #11387 crate
version table (research/work-items/RE-002-i11387-crate-version-table/table.json: 131 z_vendor directories,
79 exact, 52 ranges); the label check is RE-002-i11389-label-versions. This packet adds the licence column.

## Observations

- fetch.py read the crates.io licence field of all 328 candidate releases in table.json (every release in
  every directory's range), one request per release, 0 errors. Raw values: crates-io.json (licence,
  .crate checksum, yanked flag); run log: fetch.log.
- check.py (offline) classes each directory over all its candidate releases. 129 of 131 directories are
  permissive for every candidate. Distinct expressions: MIT OR Apache-2.0 (and its spellings
  MIT/Apache-2.0, Apache-2.0 OR MIT, Apache-2.0/MIT), MIT, Apache-2.0, CC0-1.0, BSD-3-Clause, Unicode-3.0,
  Zlib, Unlicense OR MIT, MIT AND BSD-3-Clause, CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception.
  No GPL, LGPL, AGPL or MPL expression appears.
- The 2 remaining directories are icu_collections (range 1.4.0, 1.5.0) and icu_normalizer (1.4.3, 1.5.0):
  1.5.0 says Unicode-3.0, the 1.4.x releases say "non-standard" (license-file). The two 1.4.x .crate
  files, downloaded from static.crates.io, match the crates.io checksums; both have
  license-file = "LICENSE", and that file is "UNICODE LICENSE V3" (same sha256 in both). So both ICU
  directories are Unicode-3.0 whichever release is linked.
- httpdate's range has two spellings of the same dual licence (MIT OR Apache-2.0, MIT/Apache-2.0).
- Cross-check: 136 of the 328 releases are unpacked in the local cargo registry; the license field of
  every one of their Cargo.toml files equals the crates.io value (136 agree, 0 differ).

## Inference

- Every public z_vendor dependency of #115 is under a permissive licence (ICU under Unicode-3.0),
  whichever release in its range is linked. A licence does not narrow any version range.

## Not covered

- z_forks/hyper-fork (private fork, #11388) and the Rust sysroot (#11390) are outside the 131 rows.
- Notice obligations (attribution files) are not assessed; this only classes the declared licences.
- The range and feature columns are taken from table.json as they are; this packet does not re-derive them.

## Reproduce

    python3 -B research/work-items/RE-002-i11389-licences/check.py           (offline; rewrites licences.tsv)
    python3 -B research/work-items/RE-002-i11389-licences/check.py --local   (adds the local Cargo.toml check)
    python3 -B research/work-items/RE-002-i11389-licences/fetch.py           (network, crates.io; skips releases already in crates-io.json)
