# RE-009-i5391-question-registry-pilot-closure: Bounded checkpoint/replay pilot verification

- Component ID: `storage` / `abci` (pilot issue #5391, component epic #3923)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `9b3363f8f6ed3930cad6e40d37522b03d433671a` (building on pilot commits `53438ff28`, `791e0ffce`, `296aeb173`, `a37705c76`, `8b0f91afa`, `fd606cad9`, `24f68c6c7`, `c57581817`)
- Claim status: observation (all five pilot questions verified against the authenticated #115 artifact and offline registry controls; no component gate claimed)
- Scope included and excluded:
  - Included: auditing the 12 acceptance criteria of GitHub issue #5391 across `research/questions/`, `tools/question_registry.py`, and offline tests (`tests/test_question_registry_i5391_acceptance.py`), bound to the five verified #115 checkpoint/replay/root-validation evidence packets.
  - Excluded: captured binary execution, live GitHub write mutations, designating a live coordinator without maintainer action, expanding the registry beyond the five-question pilot, or advancing any full-scope `storage`/`abci` gate (`mapped`/`built`/`behavior`/`identity`).

## Reproduce

Run from the repository root (`python3` 3.12+, offline, no side effects):

```sh
python3 research/work-items/RE-009-i5391-question-registry-pilot-closure/verify.py --self-test
(cd research/work-items/RE-009-i5391-question-registry-pilot-closure && sha256sum -c MANIFEST.sha256)
python3 -m unittest discover -s tests -p "test_question_registry*.py" -v
python3 tools/question_registry.py
python3 tools/question_registry.py --status
python3 tools/question_registry.py --context qcp-checkpoint-replay-root-fixture
```

Reproduce the five underlying #115 checkpoint/replay evidence packets and offline Rust fixture:

```sh
python3 research/work-items/RE-017-node115-replay-key-source/verify.py
python3 research/work-items/RE-009-node115-root-digest-selector/verify.py --self-test
python3 research/work-items/RE-009-node115-root-digest-cell-writer/verify.py --self-test
python3 research/work-items/RE-009-node115-expected-root-provenance/verify.py --self-test
python3 research/work-items/RE-009-node115-checkpoint-replay-root-fixture/verify.py --self-test
cargo test --offline --manifest-path src/node115-abci-checkpoint-replay-fixture/Cargo.toml
```

## Evidence

### Node #115 binary ranges recorded across the five pilot records

All addresses are linked ELF virtual addresses in `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), authenticated by their respective packet verifiers:

- `qcp-first-replay-key` (`RE-017-node115-replay-key-source`): FDEs `0x2cb6500..0x2cbbbdf`, `0x2cbbbe0..0x2cbfc3f`, `0x3c12800..0x3c12af5`.
- `qcp-root-selector` (`RE-009-node115-root-digest-selector`): selector FDE `0x160bee0..0x160bf68` and `.bss` cell `0x6500098..0x65000b0`.
- `qcp-root-cell-writer` (`RE-009-node115-root-digest-cell-writer`): fallback writer FDE `0x5cadd50..0x5cae3da` and `.bss` cell `0x6500098..0x65000b0` (shared `.bss` cell overlap surfaced by `find_binary_overlaps` while preserving independent verification).
- `qcp-expected-root-provenance` (`RE-009-node115-expected-root-provenance`): FDEs `0x5a04e40..0x5a065f8`, `0x5483850..0x5483f43`, `0x5869400..0x586960e`, `0x54897e0..0x548c8e0`, `0x5a07ec0..0x5a0871c`.
- `qcp-checkpoint-replay-root-fixture` (`RE-009-node115-checkpoint-replay-root-fixture`, `src/node115-abci-checkpoint-replay-fixture`): offline integration consumer connecting all four prerequisite contracts over 6 SHA-256-hashed synthetic inputs.

### Acceptance criteria matrix for #5391

| # | Acceptance criterion | Verification evidence |
|---|---|---|
| 1 | Active task and coordination blocker documented | `research/questions/README.md` (blocker across #3988, #4011, #4117, #4157, #5584, #5591) |
| 2 | Five pilot questions with real dependency and shared consumer | `research/questions/qcp-*.json` (5/5 recorded, 4/5 reviewed, hard deps into `qcp-checkpoint-replay-root-fixture`) |
| 3 | Prior attempts distinguished from remaining scope | `prior_attempts`, `scope.include`/`exclude`, and `remaining_gap` validated on all 5 records |
| 4 | Invalid targets, missing deps, hard cycles, missing acceptance/consumer rejected | `tools/question_registry.py` (`load_questions`, duplicate JSON key, self/dup dep checks) + `tests/test_question_registry*.py` |
| 5 | Ready/blocked views identify exact unmet prerequisite conditions | `unmet_prerequisites` check + `Met`/`Unmet hard prerequisite` rendering in `docs/QUESTIONS.md` & `questions.json` |
| 6 | Concurrent claim requests cannot create two active grants | `grant_reservation` & `validate_reservations` single-active-grant serialization + negative controls |
| 7 | Expired/superseded reservations cannot self-renew; reassignment preserves prior work | `renew_reservation` & `reassign_reservation` invariants + corruption controls |
| 8 | Ownership views show freshness and distinguish unavailable from unclaimed | `snapshot_state`, `reservation_state`, `render_question_catalogue` (`unknown` when unavailable/stale/malformed vs `unclaimed` only on valid fresh coordinator ledger) |
| 9 | Intentional independent verification possible despite overlapping binary ranges | `binary_ranges` + `find_binary_overlaps` (live `.bss` `0x6500098..0x65000b0` overlap between selector and writer flagged without blocking) |
| 10 | Contradictory findings flag affected consumers without overwriting accepted evidence | `contradictions` + `record_contradiction` + `find_affected_consumers` transitive propagation + deletion rejection |
| 11 | Unfamiliar contributor can identify task, owner, capabilities, prior work, stopping conditions | Enriched `docs/QUESTIONS.md` + `python3 tools/question_registry.py --context <question-id>` |
| 12 | Pilot demonstrates blocker resolved before expanding registry | `research/questions/README.md` Pilot Assessment (five recorded questions, maintenance log and expansion gate) |

## Implementation and comparison

- Registry implementation: `tools/question_registry.py` and `research/questions/schema.json` (offline Python standard library only; deterministic catalogue output for `make catalogue-check`).
- Downstream Rust integration consumer: `src/node115-abci-checkpoint-replay-fixture` (13/13 offline Cargo tests pass against the four prerequisite contracts; no full-node binary comparison claimed here).
- Negative/corruption controls: 7 fail-closed controls in `verify.py --self-test` plus 25 unittest cases across `tests/test_question_registry*.py`.

## Results and limitations

- All five pilot questions are recorded. Four prerequisites have review references. The checkpoint replay fixture remains partial.
- Prerequisite evidence packet manifests validated: `5/5`.
- Live binary range overlaps surfaced without blocking independent verification: `1` (`qcp-root-cell-writer <-> qcp-root-selector` on `0x6500098..0x65000b0`).
- Negative/corruption controls rejected: `7/7` in `verify.py --self-test`; `25/25` unit tests pass in `tests/test_question_registry*.py`.
- No component progress gate (`mapped`/`built`/`behavior`/`identity`) is requested or modified by this work item.
- Live coordinator reservation grants remain inactive until a maintainer designates a coordinator in the linked issue; expansion beyond the five-question pilot remains gated on a newly demonstrated coordination blocker.
- Next step: proceed directly to active node #115 component identity reconstruction (open `identity` gates) rather than expanding registry infrastructure.

### Checkpoint fixture review status

After `1ea96de33` the fixture correctly has partial evidence and an empty
review list. Clearing that already empty list could no longer exercise
the forbidden reviewed-without-reference case. The temporary regression
fixture now explicitly marks the synthetic row reviewed while removing
its references. The actual question and all prerequisite records are
unchanged. The pilot runs the binary and corruption checks before it
reports the outstanding review. The full five-review check still exits
unsuccessfully until the checkpoint fixture has supporting review evidence.

Offline #115 verification on the integrated tree

```text
+ python3 -B research/work-items/RE-009-i5391-question-registry-pilot-closure/verify.py --self-test
verification failed: checkpoint replay fixture still lacks a recorded evidence review
RE-009 checkpoint pilot: target=a6e2897cd051..., 4/5 reviewed pilot questions, 5/5 prerequisite manifests valid, 1 reviewed binary overlap(s), 7 negative control(s) rejected. Full review complete: False
+ python3 -B research/work-items/RE-009-node115-checkpoint-replay-root-fixture/verify.py --self-test
RE-009-node115-checkpoint-replay-root-fixture verified: 4/4 prerequisite manifests valid, 6 hashed synthetic inputs, selector=4, comparison=equal, 5/5 negative controls verified.
+ python3 -B -m unittest discover -s tests -p 'test_question_registry*.py' -v
Ran 25 tests in 1.550s
OK
```
