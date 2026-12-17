# RE-001 #3929 w14n31: identify peer copies by address, not census ordinal

- Component: foundation; collections peer relocation validation.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Inspected base: `412ab4c39014d6b8e885ac4b20574f3c34b67551`, the available coordinator/w14 ref. The reported coordinator failure at `7d372a5f08` was not independently inspected; the failure reproduced on this available base.
- Intended changes: only `tests/test_collections_peer_relocations_115.py` and this new packet. Existing untracked `RE-001-i11363-w13n31-finalized-set-vtables` preserved untouched.
- Status: observed validation drift, narrowly repaired. No implementation or completion-gate claim.

## Blocker and evidence

`before.log` retains the actual failure: the current window points to record 114, while the regression assumes record 108. Static inspection of the exact focused records finds the second target at 394 rather than 385. `focused.json` retains both full records and the addresses/donors occupying the obsolete ordinals. These are current-file observations, not claims about why or when the census changed. No historical Git objects are needed for replay.

The regression must exclude two later copies from its historical disjoint census while validating their current placements. An array ordinal does not identify a function. The repair finds exactly one record at each already-established target address, then still requires the current registry relocation pointer to select that record. It additionally requires one and only one overlapping live window, equal to the record being checked. No comparison, ownership field, donor, hash, FDE, relocation, historical count or negative result is relaxed. No pinned input is edited.

| ELF VA | Extent bytes | FDE offset | Donor VA | Relocation bytes |
| --- | ---: | --- | --- | ---: |
| 0x5bd0470 | 501 | 0x13c7f30 | 0x143a860 | 52 |
| 0x4529a30 | 195 | 0xeccddc | 0x2a8d4f0 | 48 |

Replay reads ELF section mapping and actual FDEs directly. It verifies the complete artifact digest, each target body digest, current unique ownership and non-overlap, focused record identity, compiler-source slice digest, donor extent, and every decoded source/destination referent. Zeroing only the declared four-byte relocation fields makes each target and donor byte-for-byte equal to its compiler-source slice. This is relocation-qualified evidence, not raw whole-function identity: 100 of 696 bytes are declared relocation fields. Helpers, data contents, indirect-call closure and whole-node equivalence remain outside this proof.

The existing regression independently replays the original 442 groups, 591 witnesses and 2,130 scored candidates, retaining the 1,900 registered predictions, 456 exact outcomes and all residual/rejected predictions. These counts describe that historical experiment, not current reconstruction completion.

## Reproduce

From repository root, all commands were issued through the authorized `./run` controller in the private Boat Linux checkout; no captured executable was run:

```
make doctor verify
python3 -B tools/run_tests.py tests --only test_collections_peer_relocations_115.py
make index
python3 -B tools/fde_extents.py --release 115
python3 -B research/work-items/RE-001-i3929-w14n31-peer-record-identity/replay.py
make verify
python3 -B tools/run_tests.py tests --only test_collections_peer_relocations_115.py
git diff --check
```

Python 3.12.3; GNU binutils 2.42; available rustc 1.95.0 (59807616e 2026-04-14). No compilation required. Ghidra and rustc 1.94.1 are unavailable and unnecessary for this static check. `index.log` and `fde.log` retain index generation; neither is used as a function-semantic proof. Replay derives extents afresh without requiring ignored work files.

`replay.py` runs without arguments and uses focused record content rather than a changing full-registry hash. It rejects missing/duplicate records, donor/body-hash/end/referent changes, overlapping ownership, component changes, stale pointers, and target opcode/relocation-byte mutations. It also runs the actual complete regression and injects overlapping ownership into that regression to verify rejection. Full-scope tests remain the coordinator's responsibility; no duplicate full-suite run and no gate edits.

## Results and limitations

See `before.log`, `after.log`, `replay.log` and `verify.log` for actual results. Original failure and all existing pinned negative evidence are retained. No source implementation, shared tool, registry, generated file or existing packet is changed. No external services, live traffic, signing, target execution or GitHub action was used. New authored code/documentation is MIT; source byte evidence retains its existing provenance.

Next question: validate unresolved helper/data closure of the historical relocation-qualified candidates before promoting any of them to stronger identity claims. This packet only unblocks faithful replay of the established historical experiment.
