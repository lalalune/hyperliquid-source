Exact base 8fd8db680ec4bfef40996e5616bce3d5156d0b86. Windows Python3.12.14/Capstone5.0.6.
Before 76 isolated files/373 reported tests;
after 77/379. Same 23 failing files,
8 failures/18 errors/9 skips;
exact identical FAIL/ERROR header multiset. All six new methods pass including
actual compiler/shared-safe-scan/corpus/control comparison. Focused run five
passes/one explicit compiler skip; real preflight/full run separately perform
23616 comparisons. The skip is not counted as a compiler pass.
Required exits: doctor=1, verify=1, imports=1, packets=1, catalogue=0, reproduce=1, full-tests=1.
Catalogue passes; existing GNU/GPG/import/LFS prerequisites remain failures.
No full-suite/hosted-CI success claim. Full after log SHA256 6a97ca7c58d72dc7282010dc5c6017a360c1e9b79aa3a4f6a5ba47b7d072fef5.
Actual Cargo1.94.1 offline/locked Linux-target release build passes separately.
Direct-rustc flags and source/model/compiler/object hashes remain in the record.
Source/test/comparator/proof bytes are frozen before the full sweep; only
validation prose and manifest are finalized afterward. No captured execution,
byte-identity credit or component-gate advancement.

2026-12-11 CMOV semantics fix: tools/evm_amount_scale.py again applies the Intel SDM CMOVcc rule (a not-taken 32-bit CMOV still clears DEST[63:32]; a memory source is loaded whatever the condition), which 4309f5dbd had dropped. `rust-validation.json` was regenerated with the packet's own checker and direct Linux rustc 1.94.1 (Capstone 5.0.7). Only the shared-engine digest changed. Counts, mismatches (0), native records, own code/object digests, raw-comparison digests and controls are unchanged, and the regenerated capstone listings are byte-identical to the retained ones. An instrumented census of this run executed no CMOV through the shared engine.
