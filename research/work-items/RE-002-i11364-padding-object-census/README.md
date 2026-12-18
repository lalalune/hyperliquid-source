# RE-002 #11364: fresh-object census of selected unwind padding candidates

- **Component ID:** RE-002 build provenance / exception metadata; no acceptance gate.
- **Target:** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Validation basis:** `c6aea93ba7c9daa7181f60b3b2fa874d5e3b010b` (fetched main, including merged PR #11483).
- **Selection basis:** `375aeb7a680b955d7e2fa2a18e270c2dd7e7dec9`; source bulk `results.tsv` SHA-256 `c1e44e80f8a69dffde3f998d13c484d14a5755d1bb59bc8c1fc030fad2457742`.
- **Prior controls:** commit `314a354bd042426eed48756a66c2e5f99fa311b5` (merged PR #11483), preserved in `prior-rebuilds.json`; that PR head is not changed by this work.
- **Bounded question:** for the fixed 149 padding rows selected at the selection basis, which candidates can be reproduced in fresh Linux objects, and what are their actual rebuild FDE positions?
- **Scope:** all 37 selected harness IDs, combined into 36 unique build groups because harnesses 817 and 847 name the same `@16` source. Static classification, compilation and relocatable-object parsing only.

The validation ledger contains 302 padding rows. Of the original 149, 46 remain and 103 now select equal records. The other 256 padding rows are new and outside this follow-up. Of the 55 fresh observations below, 22 remain selected padding rows and 33 now have equal records from other candidates. `selection.tsv` pins the original 149 rows with resolved symbol strings and original build-group paths, so reused numeric harness IDs and superseded ledger rows cannot retarget the census. None of the 36 selected source groups changed between the selection and validation bases.

## Method

`object_census.py` revalidates every selected row directly against node #115: direction, node FDE VA, node CFA size, candidate record hash, padding-only comparison cause and unpadded CFA program. It then attempts every unique selected build group. Builds use the existing offline harness configuration and dummy linker, the documented native RocksDB setup, and opt-level 3, thin LTO, overflow checks and 16 codegen units for names ending `@16`.

Each reproduced candidate must match its exact symbol, code outside relocation fields, selected record hash and padding-only comparison cause before its object position is recorded. Independent output shards were merged by `(start, harness)` only when duplicate observations agreed except for their object paths. A reproduced observation removed a stale missing observation from another shard; misses and build failures otherwise remained explicit.

The runner checkpoints `census.json` after every group. `--check` requires all 36 expected build groups and exact coverage of all 149 selected rows, rejects duplicate or overlapping reproduced/missing rows, validates the static transformations and raw census, checks summary drift and prior controls, and verifies the eight-byte alignment arithmetic of every fresh final FDE. No captured executable or compiled harness is run.

## Results

| Measure | Count |
| --- | ---: |
| Fixed selected padding rows | 149 |
| Selected directions | 70 node-padded / 79 rebuild-padded |
| Attempted build groups | 36 / 36 |
| Fresh reproduced rows | **55** |
| Fresh reproduced directions | 25 node-padded / 30 rebuild-padded |
| Missing rows | **94** |
| Missing directions | 45 node-padded / 49 rebuild-padded |
| Ordinary misses after successful builds | 93 |
| Misses attributable to a failed build | 1 |
| Failed build groups | 1 |

The 55 fresh rows occupy 42 distinct object positions. Some compiled functions compare against several node addresses. The following table counts node rows, including those shared positions.

| Direction and rebuild position | Count |
| --- | ---: |
| node-padded, non-final FDE | 16 |
| node-padded, **final but unmarked** FDE | 9 |
| rebuild-padded, final and marked FDE | 30 |

Harness 101 (`research/work-items/RE-010-i3912-direct-action-decoders-wave2/harness`) failed before producing objects because Cargo would not update its lock file under `--locked`. Its selected start `0x5c3edf0` is the one build-error miss, not an ordinary no-candidate observation. The exact build note is retained in `census.json` and `builds.tsv`.

### Final-but-unmarked counterexamples

All nine node-padded rows below are final in their fresh objects but have no four-byte final-FDE padding mark. In each case `section offset + 16 + CFA bytes` is already eight-byte aligned.

| Start | Harness | Rebuild FDE | Section offset | CFA bytes | Record end |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x144caa0` | 79 | 26/26 | 1428 | 52 | 1496 |
| `0x162c230` | 79 | 18/18 | 788 | 68 | 872 |
| `0x1669390` | 79 | 37/37 | 2332 | 68 | 2416 |
| `0x167afd0` | 79 | 3/3 | 136 | 64 | 216 |
| `0x168d230` | 79 | 12/12 | 492 | 12 | 520 |
| `0x2e4fc70` | 53 | 30/30 | 888 | 40 | 944 |
| `0x4592620` | 79 | 26/26 | 1428 | 52 | 1496 |
| `0x473c830` | 79 | 22/22 | 1036 | 68 | 1120 |
| `0x5cf0700` | 40 | 25/25 | 1384 | 64 | 1464 |

The nine rows represent eight distinct object positions. Addresses `0x144caa0` and `0x4592620` refer to the same FDE 26/26. Only `0x168d230`, `0x2e4fc70` and `0x473c830` remain selected padding rows in the validation ledger.

Thus a padding mark implies a final FDE in these objects, but the converse is false. The 16 non-final node-padded rows separately show that an unmarked FDE is not necessarily final.

## Preserved controls

The five observations from the prior packet are retained independently in `prior-rebuilds.json` and are not added to the fresh total:

- `0x15472b0`: rebuild-padded, sole and final FDE.
- `0x1454c30` and `0x2f1e360`: node-padded, non-final rebuild FDE 19/33.
- `0x5cf0700`: node-padded, **final but unmarked** rebuild FDE 25/25; offset 1384 plus the 80-byte unpadded record ends at 1464.
- `0x2f1da70`: node-padded, non-final rebuild FDE 33/36.

All five also reappeared in this census and are each counted once within the 55 fresh rows, never as five additional fresh discoveries. The two prior missing starts, `0x47510a0` and `0x5cae530`, remain explicit fresh misses in harness 40. Their prior-missing records are preserved even though later main-branch bulk results contain newer exact matches from other harnesses.

## Reproduce

Run from the repository root on Linux with rustc/cargo 1.95.0. The captured node is only parsed.

```sh
p=research/work-items/RE-002-i11364-padding-object-census

# Resume or rerun selected original harness IDs.
python3 $p/object_census.py --census --harness 153 40 --report --check

# Full fixed census (36 build groups).
python3 $p/object_census.py --census --report --check

# Static verification without rebuilding.
python3 $p/object_census.py --check
python3 research/work-items/RE-002-node115-unwind-comparison/compare.py --header --check
python3 -m unittest tests.test_unwind_comparison_115 -v
make verify
```

`selection.tsv` is the fixed input scope. `directions.tsv` regenerates the same selection with hexadecimal node FDE VAs, resolved symbols and original build groups. `builds.tsv` is the compact per-group attempt ledger. `census.json` stores raw object names, positions, offsets, record sizes, misses and build errors. `summary.json` binds both the selection-basis and validation-basis bulk ledgers by SHA-256. `MANIFEST.sha256` binds all packet files.

## Limitations and next question

A reproduced candidate is bound by code outside relocation fields and can be a compiled twin; this is not source ownership evidence. Fresh object positions describe the rebuild, not the unavailable original input-object offsets of the linked node. A marked FDE is final, but an unmarked FDE can be final-aligned or non-final. Ordinary misses and failed-build misses remain distinct and receive no identity credit.

No code window, registry entry, generated progress metric or acceptance gate changes. Padding marks remain insufficient by themselves to establish codegen-unit borders. The 94 unreproduced rows and the original node input-object layout remain open; the 153 newer bulk padding rows are a separate census question.

## Validation

- `python3 object_census.py --report --check`: passed with 149 selected rows, 36 attempted groups, 55 fresh rows and 94 misses.
- Focused verifier corruption controls: passed; a dropped ledger row, duplicated missing row, reproduced/missing overlap and dropped build group were each rejected.
- `python3 -m unittest tests.test_unwind_comparison_115 -v`: 5 tests passed, including object-reader corruption controls.
- Bulk `compare.py --header --check`: exited successfully; 106143 windows rechecked and the derived frame-header bytes matched. After merged #11483, the command reports 56 windows no longer registered as compared.
- `make catalogue` and `make catalogue-check`: passed on the validation basis. Unrelated generated progress/asset drift was excluded from this packet.
- `make verify`: pinned artifact/signature and import checks passed, but packet verification is blocked by a pre-existing cross-packet digest mismatch. `RE-001-node115-l1shared-low-expiry-unwind/MANIFEST.sha256` expects `7596312b98318c050ffc8365ff8b9bca2db7eecb04ad525bc55d4cc05a92d606` for `../RE-001-i3914-l1-shared-unwind-rebuilt/verify.py`, whose actual SHA-256 is `1618df0e281e54d3876de57dcf6467103ce89f4232c46df95d90c299408b374f`. Those unrelated files are clean and unchanged here; this packet's own `MANIFEST.sha256` passes `sha256sum -c`.
- `git diff --check`: passed.
- Full `make test` was not run in this worktree.
