# Bounded reconstruction questions

This five-record pilot exists to unblock a concrete #115 task: connecting the
selected checkpoint restore and first replay path to a root-validation fixture.
The broad queue (`docs/TASKS.md`) and component epic (#3923) did not identify
that work's exact prerequisites or remaining gaps. The original pilot drew on
#3988, #4011, #4117, #4157, #5584 and #5591. In particular, #4157 left the
external H+1 expected-root source unresolved, while #5584 and #5591 recorded
related selector and selected-writer attempts without a shared dependency
record. This made it possible to start downstream fixture work without a
required input contract, or repeat the manual history audit.

## Record contract

Each `qcp-*.json` record is bound to the exact node #115 artifact
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and
component. It contains:

- a stable ID, question, work type, include/exclude boundary, and separate
  readiness and evidence statuses;
- prior pull requests with their relationship to this question;
- a plain description of the remaining gap;
- hard or soft dependencies, each with a required contract and condition;
- a shared downstream consumer and concrete acceptance requirements;
- required capabilities, reviewed evidence, the active component issue, and
  the pilot issue (#5391);
- optional `binary_ranges` (verified #115 address spans, allowing overlap review
  without blocking independent verification) and `contradictions` (linking
  conflicting findings without silently overwriting accepted evidence).

`schema.json` describes the record fields. `tools/question_registry.py`
validates the five-record pilot, duplicate JSON keys, target digest, component
IDs, reference formats, required and optional fields, dependency IDs,
self/duplicate dependencies, hard dependency cycles, readiness consistency with
unmet hard prerequisites, reviewed-evidence citations, binary range overlaps,
and open contradiction preservation. `make catalogue` includes the generated
JSON (`research/catalogue/questions.json`) and `docs/QUESTIONS.md`;
`make catalogue-check` verifies both are current. Run
`python3 tools/question_registry.py --context <question-id>` to emit a compact
self-contained task brief for a single question. The questions never set the
four component gates in `research/progress.json`.

## Read-only ownership and review context

Run `make question-ownership-refresh` to fetch linked issue assignments and
attempt PR state, author, requested reviewers, and reviews on the current PR
head through the installed `gh` command. It performs GET requests only; it does
not create or edit issues, comments, labels, or assignments. Then run
`make catalogue` to regenerate the views. The snapshot timestamp and a
30-minute freshness limit are retained. `python3 tools/question_registry.py
--status` reports whether the snapshot and any coordinator reservation ledger
are currently fresh. Stale, malformed, or missing data is **unknown** (never
reported as unclaimed). An open PR's author is displayed as an attempt author,
not as an exclusive task owner.

## Reservation and handoff

The pilot does not assign an owner. A maintainer must designate one coordinator
before reservations become active. Only that coordinator serializes grants in
the optional ledger (`research/questions/reservations.json`) and updates the
linked GitHub issue. `tools/question_registry.py` enforces the coordinator
state machine (`validate_reservations`, `grant_reservation`,
`renew_reservation`, `reassign_reservation`, `active_reservations`):

- Each grant records the question ID, definition revision, owner, reservation
  revision, UTC `granted_at` and `expires_at`, `handoff_url`, `supersedes`, and
  `prior_work`.
- Concurrent claim requests for the same question are serialized so at most one
  active grant exists at any UTC timestamp; competing active grants are
  rejected.
- Expired or superseded reservations cannot renew themselves and require a new
  coordinator grant.
- Reassignment supersedes the previous grant and must preserve all earlier
  `handoff_url` and `prior_work` links.
- When `reservations.json` is absent, malformed, or stale, generated views show
  reservation state as **unknown**; only a valid, fresh coordinator ledger with
  no active grant displays a question as **unclaimed**.

Independent verification may overlap another question's binary range when its
scope and comparison are explicit (`find_binary_overlaps` flags overlaps for
review without classifying them as duplicates). Contradictory evidence
(`record_contradiction` / `find_affected_consumers`) links to the earlier
reviewed claim, preserves its `evidence_status` and `evidence_review`, and
flags every direct and transitive dependent question and downstream consumer
for reassessment until an explicit recorded review resolves it.

## Pilot assessment

### Blocker resolution

The documented coordination blocker on the #115 checkpoint/replay/root-validation
path was resolved for the offline consumer. All five questions are recorded.
The four prerequisites have review references. The checkpoint replay fixture
has partial evidence and its review is still open. The final pilot check
reports this missing review after it runs the negative controls.

1. `qcp-first-replay-key` (`RE-017-node115-replay-key-source`, #3988, #4011):
   restored height `[S+0x28]` and round `[S+0x30]` handoff to `+0x9a0`/`+0x9a8`.
2. `qcp-root-selector` (`RE-009-node115-root-digest-selector`, #5584, merged at
   `791e0ffceea75d14b15d82e6bc19294a6ea2e659`): selector FDE `0x160bee0..0x160bf68`
   and fallback `0x5cadd50` reading `.bss` cell `0x6500098`.
3. `qcp-root-cell-writer` (`RE-009-node115-root-digest-cell-writer`, #5591,
   merged at `791e0ffceea75d14b15d82e6bc19294a6ea2e659`): fallback writer FDE
   `0x5cadd50..0x5cae3da` storing three qwords at `0x6500098 + {0, 8, 16}`
   (explicitly sharing `.bss` range `0x6500098..0x65000b0` with
   `qcp-root-selector`, surfaced as a reviewed non-blocking overlap).
4. `qcp-expected-root-provenance` (`RE-009-node115-expected-root-provenance`,
   commit `24f68c6c79cbb92766390af2462862a970bd264e`): single-owner `0x5a04e40`
   join (`&ctx.state = ctx+0x450`), `H -> H+1` saturating increment, external
   `0xdd` vote ingestion into `S+0x3e50`, finalizer drain via `0x5afa030`,
   post-comparison local root write into `ctx+0x400`, and complete 27-site
   `.text` census of `+0x3e50`.
5. `qcp-checkpoint-replay-root-fixture`
   (`RE-009-node115-checkpoint-replay-root-fixture` and
   `src/node115-abci-checkpoint-replay-fixture`, commit
   `24f68c6c79cbb92766390af2462862a970bd264e`): independently checked offline
   fixture joining all four prerequisite contracts over 6 SHA-256-hashed
   synthetic inputs with positive and negative controls.

Reproduce all five prerequisite and integration checks against node #115:

```sh
python3 research/work-items/RE-017-node115-replay-key-source/verify.py
python3 research/work-items/RE-009-node115-root-digest-selector/verify.py --self-test
python3 research/work-items/RE-009-node115-root-digest-cell-writer/verify.py --self-test
python3 research/work-items/RE-009-node115-expected-root-provenance/verify.py --self-test
python3 research/work-items/RE-009-node115-checkpoint-replay-root-fixture/verify.py --self-test
cargo test --offline --manifest-path src/node115-abci-checkpoint-replay-fixture/Cargo.toml
python3 research/work-items/RE-009-i5391-question-registry-pilot-closure/verify.py --self-test
```

### Maintenance observed during the pilot

Keeping the five-record pilot accurate required seven small, bounded changes:

- `53438ff28`: initial five-record schema, validator, and catalogue integration.
- `296aeb173` / #7099: updating `qcp-root-selector` and `qcp-root-cell-writer`
  after their packets merged at `791e0ffce`.
- `a37705c76` / #7192: deriving ownership-refresh issues from question links
  instead of hardcoding issue numbers.
- `8b0f91afa`: failing closed to `unknown` on malformed ownership snapshots.
- `fd606cad9` / #8057: paginating PR review lookups beyond 100 reviews.
- `24f68c6c7`: resolving `qcp-expected-root-provenance` and delivering the
  bounded offline fixture `qcp-checkpoint-replay-root-fixture`.
- `c57581817`: enforcing that `evidence_status: "reviewed"` cites at least one
  `evidence_review` record.
- This closure update: adding executable prerequisite readiness checks,
  coordinator reservation serialization/expiry/reassignment enforcement,
  overlapping binary range flagging, contradiction-to-consumer reassessment
  propagation, compact `--context` generation, and the pilot closure packet.

### Expansion gate and remaining limits

The registry solved task-selection and prerequisite ambiguity for this bounded
five-question slice without claiming semantic correctness or advancing any
full-scope component gate (`mapped`/`built`/`behavior`/`identity`). Do not
expand the registry beyond this five-question pilot unless another active #115
reverse-engineering task documents a comparable coordination blocker under
`CONTRIBUTING.md`. Live coordinator grants remain inactive until a maintainer
designates a coordinator in the linked issue; the executable reservation
protocol is validated offline in `tests/test_question_registry_i5391_acceptance.py`.
