# Verification on baseline 9ff90c2961

- make doctor: native objdump/readelf and Rust 1.95.0 available; Ghidra unavailable.
- verify.py --write --builds --current: PASS, 107 FDEs, 160 controls, two clean
  offline locked Rust 1.95.0 builds/tests. No byte match claim.
- Original owner-ledger unittest: PASS, 426 extents and 289 altered facts checked.
- make reproduce: PASS, both authenticated artifact inventories reproduced.
- make verify test: FAIL at verify on pre-existing repository-test.log.gz packet
  digest mismatch, also observed before edits. Artifacts and imports pass.
  The failure is in RE-001-i11358-w11n11-metadata-content-gate, unchanged here.
- make test run separately with a 60-second bound; see repository-suite.log.
  This is an incomplete full repository suite, not a pass.
- make catalogue and make catalogue-check: PASS; generation produced no tracked
  changes on this base. Generated files were not hand-edited.
- Separate make test: timeout exit 124 after 60 seconds; incomplete, no suite
  success claimed. Retained raw output in repository-suite.log.
