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

# Refresh on a6bfec9422

Rebased only the new census commit onto current main, excluding the previous
closed/superseded upper-action-field packet. Replayed --write --builds --current:
PASS, 107 FDEs, 160 controls, two fresh offline Rust 1.95.0 test builds. Current
snapshot has 93 exact registrations and 14 residuals (55,671 bytes). The
original owner-ledger tests also pass on this base. repository-checks.log now
contains the refreshed make verify failure on the same baseline manifest.
The earlier snapshot comparison failed after main changed the ledger; the
snapshot was regenerated explicitly, not treated as a successful replay.
- Refreshed final replay --current: PASS. Final make catalogue and
  make catalogue-check: PASS. Committing only generator-produced outputs.
- swarm_push.sh rejected the baseline manifest failure; PR #11517 is the
  user-authorized fallback. The prior closed PR is excluded from its branch.
