# Validation at baseline b0a24774a4

- `make doctor`: analysis_ready=true, exact_rebuild_ready=false; native Ghidra unavailable.
- `verify.py --write --builds`: PASS; 15 negative controls; 3 identified FDEs,
  938 bytes; no registry overlaps. Two clean offline locked Rust 1.95.0 vaults
  test builds passed. See offline.log. No serializer byte equivalence claimed.
- `python3 -B -m unittest discover -s tests -p test_vaults_i3925_owner_ledger_115.py -v`:
  PASS; original ledger replay still passes (426 extent controls, 289 altered facts).
- `make reproduce`: PASS; authenticated node/visor and reproduced both inventories.
- `make verify test catalogue-check`: stops at `make verify` after artifact/import
  authentication passes; existing packet digest mismatch on repository-test.log.gz.
  The failing packet is RE-001-i11358-w11n11-metadata-content-gate.
  Expected d12f40e25855022fb0c5dcccf99dc085c6988bd6f6c51659a4e8308caf8ef03c;
  actual d109e896aa911c3fb7c625b7dc2d0c4d3b3c46ab4c630d397948f55379c66e5e.
  This packet and its log are untouched. The failure preceded our changes.
- `make test`: launched separately; full 3,400-file suite remains incomplete.
  No complete repository-suite success claimed. Live output is in ignored
  work/vaults-3925-b/tests.log.
- Initial `make catalogue-check`: stale research/catalogue/components.json after
  adding this packet. Regeneration is performed with `make catalogue`.

Only static target analysis and execution of reconstructed offline tests occurred.
No full-scope progress gates changed. Python 3.12.3, GNU objdump 2.42;
Capstone version is recorded in offline.log. Native target was not executed.
- Post-regeneration `make catalogue-check`: FAIL, reporting stale
  docs/assets/research-progress.svg even after make catalogue. This is retained
  as an unresolved repository check; generated files were not hand-edited.
- `/workspace/bin/swarm_push.sh`: rejected the same pre-existing packet digest
  mismatch. Used the explicitly requested PR fallback; no check bypass flag.
- Rebased onto 08c2d52f10 after PR #11495 reported generated-file conflicts;
  kept upstream generated files and reran make catalogue. Packet verifier passes
  on that revision; make verify still fails on the same baseline digest mismatch.
- Stopped the incomplete full-suite runner after rebase changed its input tree
  (it had reached at least 67/3400 files). This is not a full-suite result.
