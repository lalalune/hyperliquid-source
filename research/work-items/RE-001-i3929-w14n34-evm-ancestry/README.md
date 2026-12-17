# RE-001 #3929: repair the i3918 EVM ancestry validation blocker

- Worker: w14n34; component: evm (current registry allocation).
- Sole target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: coordinator/w14 `e1809c5c0` (full identity in tools.json).
- Claim: observed validation repair, not new implementation/function coverage.
- Changed scope: only `tests/test_evm_i3918_remaining_relocations_115.py`
  and this new packet. Existing evidence, reconstruction source, shared tools,
  registries, generated catalogues, and acceptance gates are unchanged.

## Blocker and minimal repair

The assigned regression fails twice with `KeyError: 'id'` in the original
packet's `run_placement`, before target-window selection finishes. See the
unaltered `before.log`. This reproduces on the newest available coordinator/w14
ref; no fetch or historical Git object is used by the proof.

Six current EvmDbSerde `Visitor::expecting` windows have compact inline
`prior_candidate` records containing evidence, source and relocation fields,
but no duplicated identity/label. The original helper replaces the whole window
with that compact record. Its expecting exclusion then lacks both the label and
ID. Inherited metadata is necessary to apply the original exclusion rule.

The private replay module overlays inline ancestry fields onto their enclosing
record, rejects changes in physical target identity, and preserves explicit
historical fields. The historical algorithm is loaded as a uniquely named private
module with only that helper replaced. Its pinned source remains unchanged.
No special window-ID exemption, changed expected metric, skipped test, new mask,
or swallowed prediction failure is used. All original tests and assertions remain.

Some unrelated ancestry records rename IDs or reattribute dependencies; the helper
does not equate those descriptive fields with physical identity. The 64 focused
windows independently require exact current ownership/identity and exact recovered
historical records. Indirect ancestry is not newly resolved by this repair.

## Evidence

`focus.json` retains the six complete recovered window records and their exact
census records at explicit JSON pointers. Those census records classify the
functions as storage, while the current registry allocates them to evm. The replay
preserves both facts; it does not infer semantic ownership from allocation. All six
are excluded from the remaining-relocations batch by its existing expecting rule.

`target-records.json` records complete bytes, file offsets, ELF VAs, SHA-256s and
Capstone disassembly for the six 25-byte functions. The replay derives these again
from the authenticated ELF and checks their real `.eh_frame` FDE extents. It also
checks all 58 historical placement windows against actual #115 bytes, authenticates
current source/evidence files, checks relocation-record ownership, and rejects any
live window overlapping one of the 64 focused extents. Existing ignored FDE/index
files were available; the replay independently decodes `.eh_frame` rather than
trusting those generated files.

The preserved historical result is 58 upgraded windows / 24,185 bytes, 208 of
634 relocation slots placed, 426 still masked, 815 additional raw-equal bytes,
and 25 fully raw-equal windows / 6,957 bytes. `placed.bin`, `comparison.json`
and `previous.json` must reproduce byte-for-byte, including witness bindings
and negative-control counts. They are not rewritten or copied into this packet.
The staged registry still passes the original full `byte_progress.load_coverage`
check and a second placement replay (idempotency).

## Controls and retained negatives

The existing 208 shifted-target, four shifted-jump-table, 58 unmasked-bitflip and
58 reversibility controls remain. Additional controls reject physical ancestry
identity mutations, missing current ownership, overlaps, changed ownership,
changed target/source hashes, and wrong historical relocation pointers. Both
wrong-sized and same-sized corrupted target images fail artifact authentication.
Every historical and current focused source body also rejects an unmasked bit flip.
Nested compact ancestry is positively checked. Mutation tests check specific error
messages so an unrelated proof failure cannot masquerade as successful rejection.

`intermediate-negative.log` retains the first repair experiment's failures:
requiring every unrelated prior record to carry a source was overrestrictive,
and debug-wave2 records use hexadecimal VAs and `body_*`, not `source_*`, fields.
The final proof accepts those documented encodings explicitly, with the same
extent/offset/hash comparison. `after-initial.log` retains the first passing run
before stricter mutation-reason and disassembly replay checks were added.

## Reproduce

Run from the repository root, using Python 3 and the installed Capstone version
recorded in `tools.json`. All analysis is static; no captured executable runs.
The packet requires existing committed evidence and the authenticated artifact,
not Git history, network access, absolute checkout paths or a whole-registry hash.

```sh
python3 -B tools/run_tests.py tests --only test_evm_i3918_remaining_relocations_115.py
python3 -B research/work-items/RE-001-i3929-w14n34-evm-ancestry/replay.py
make verify catalogue-check
git diff --check
```

The no-argument replay authenticates and recomputes the focused evidence, reproduces
the original placement output, then runs the focused regression including its
staging test. `replay.log` records the final result. `validation.log` records the
repository checks before final manifest sealing. `MANIFEST.sha256` covers every
file in this packet except itself. Initial `make doctor verify` also passed;
doctor reported static analysis ready but exact rebuild not ready, and no Ghidra.

## Results and limitations

This resolves a concrete regression blocker; it does not complete RE-001, HyperEVM,
or any full-scope reconstruction gate. No new Rust code, linked implementation,
runtime behavior, function ownership classification, helper closure, whole-ELF
identity or network compatibility is claimed. FDE ranges alone are not proof of
semantic boundaries; here they support the existing compiler-window comparisons.
Final focused replay passes all six tests. `make verify` passes. The separate
`catalogue-check` fails with `Stale catalogue: research/catalogue/byte-coverage.json`;
its registry inputs and generated files were not edited by this repair. The raw
failure remains in `validation.log`; regenerating shared files is outside this
assignment. The full suite is deliberately left to the coordinator. All 426 unresolved
relocation slots remain unresolved and masked under their original records.
Next work is independently establishing those remaining destinations, not changing
the historical comparison to declare them resolved.
