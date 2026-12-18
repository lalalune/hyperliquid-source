# RE-001 #3929: replay compiler candidates independently of registration

- Component: foundation / serialization fork reader compiler evidence.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `75ac873a2a21732445f18a81b10253ae1b1e398e`, the available `refs/remotes/coordinator/w14` when the clean checkout was branched as `codex/repair-w14n4`.
- Assigned files: `tests/test_fork_reader_replay_115.py` and this new packet only. No shared registry, implementation, tool, generated file, or existing evidence was edited.
- Claim: validation blocker repaired; no new function, byte-coverage credit, or acceptance gate claimed.

## Blocker and evidence

`regression-before.log` retains the requested isolated test failure: `209 != 234` at the group cardinality assertion. The registry shard is a selection of registered owners, not the archive of all compiler candidates. The original JSON census has 198 candidates; its current shard contains 173. The other 25 are the ledger's `paired` rows, currently owned by the SmallMap wave-5 records. Their extent is 14,802 bytes. `focused-census-records.json` preserves those exact 25 original census records, including ELF virtual addresses, source offsets, target/compiler digests and every relocation field. Replay compares this snapshot to the retained census, without historical Git objects.

The earlier replay packet's statement that the original shard remains a complete reference is inconsistent with the current shard. The original census and compiler archive remain complete. The original packet and its negative evidence remain untouched. Existing tools already read and compare these records, so no tooling change is needed.

The fix obtains JSON compiler facts from the hash-checked census rather than assuming every original candidate is registered in that shard. All shard entries must still exist in that census and agree on candidate identity, bounds, target digest, source archive/offset/length/digest and relocation pointer. Reviewed attribution remains in the shard where present. Candidates absent from the shard retain census attribution and must independently match their registered owner. No count, ledger digest, compiler digest, expected byte count or relocation expectation was refreshed.

An intermediate check exposed census `rust-core` versus shard `vendored-crates` attribution at VA `0x3f868e0`, a `serde_core::de::DeserializeSeed` implementation for `core::marker::PhantomData<T>`. The mismatch is retained in `intermediate-attribution-failure.log`. This repair does not infer dependency ownership from symbol spelling or rewrite either record; it preserves the original test's comparison against reviewed shard metadata and verifies compiler facts independently. Missing candidates still must match owner attribution.

## Target-grounded validation

The test authenticates the entire target, parses `.text` and actual `.eh_frame` FDE extents afresh, maps ELF VA to file offset using `.text.offset - .text.address`, and compares all 234 compiler bodies against their complete target extents. It retains original source-archive hashes, source slice hashes, relocation-record bounds/offset/digest checks, zero-filled four-byte compiler relocation fields, ledger counts and historical-owner chain requirements. Every selected current owner must also have the correct target, full FDE extent, target digest, attribution and a compiler body that compares successfully against #115. Every current interval overlapping a selected range must be that range's single owner, including owners whose start is outside the selected set.

All 234 bodies remain raw-unequal: 159,533 extent bytes, 143,856 raw-equal bytes, 143,113 equal non-relocation bytes and 4,105 recorded relocation fields. These are revalidated historical results, not new coverage. The only normalized fields are the recorded four-byte relocation operands passed to the existing comparator. There is no byte transplantation or target execution.

`replay.py` runs without arguments from the repository root. It checks the focused snapshot and executes the full repaired test, then mutates only in-memory copies to reject missing owners, overlapping owners, wrong target identity, wrong target body hash, compiler source-offset corruption, lost historical-owner identity, a changed original relocation record, and changed target bytes. The original test also rejects an opcode mutation in each of the 234 compiler bodies. No negative control writes fixtures or registry changes to disk.

## Reproduce

All work ran through the supplied `./run` controller in the assigned Boat Linux repository. No network, captured binary execution or compiler build was needed.

```sh
make doctor
make verify
python3 -B tools/run_tests.py tests --only test_fork_reader_replay_115.py
python3 -B research/work-items/RE-001-i3929-w14n4-fork-reader-census/replay.py
make verify
git diff --check
```

Python 3.12.3; binutils 2.42; rustc 1.95.0 is available but not invoked for this repair. `doctor.log` records exact tool availability. FDE data is read directly from the authenticated ELF; ignored index generation is unnecessary. Packet manifest hashes all packet files except itself.

## Results and limitations

The focused regression passes with all 234 candidates retained. `replay.log` records positive and mutation results. `regression-after.log` retains the isolated test output. `make verify` fails both before and after on an existing packet reference to `../../../src/node115-base/src/l1_map.rs` with a digest mismatch; both full logs are retained. Target hashes/signatures and the 39 imported files/pins pass before that failure. The exact manifest entry and actual source hash are retained in `unrelated-verify-blocker.json`. This unrelated mismatch is outside the exclusive edit scope and was not changed. The coordinator owns the full regression suite; it was not duplicated.

This is an offline compiler-evidence replay, not a rebuild or an executed behavior comparison. Exact linked call targets, data/relocation closure, actual monomorphization identity and integrated node equivalence remain unresolved. Current-owner comparison does not resolve those gaps. All full-scope gates remain unchanged. Next step: the coordinator can integrate this focused fix and rerun the full suite, separately addressing the existing packet/source hash mismatch.
