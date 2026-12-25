# RE-010: node #115 success-reply dispatcher boundary `0x36aec00..0x36aef61`

- **Task / component**: `RE-010` P2 Exchange handlers, `action-dispatch` component. This is the bounded next #115 item for the unregistered success-reply dispatcher; it is distinct from the delivered RE-003/RE-004/RE-005/RE-006/RE-007/RE-008/RE-009 and RE-014 packets.
- **Bounded question**: What is the exact boundary contract of the 865-byte success-reply dispatcher FDE `0x36aec00..0x36aef61`: its 199 instructions, 15-word relative jump table at `0x799db0`, the next function's table that follows it at `0x799dec`, tag load/store at `+0x0c` and `+0x31f`, 12 direct callers with first-level owners `0x27048a0`/`0x2705280`/`0x2c70fe0`, the unresolved by-value versus by-reference caller ABI conflict, unresolved success tags 3/4/6/12/13, and handoff boundary to downstream writers?
- **Target release and full SHA-256**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, declared size `105896032`. The authoring checkout contained only the 134-byte Git LFS pointer (`ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`); it was not hydrated.
- **Source/reference commit**: repository base `52be661f01429ed9abcec858b6b9b93e38f666ac`; all pinned observations come from repository evidence files listed in `census.json`. No reference source was copied.
- **Claim status**: FDE coordinates, size, body hash, 15-arm table map, table end, tag store, caller count and caller ABI conflict are repository-recorded static **observations** (see evidence files). Fixture questions are **inferences**. Target behavior and all 12 fixtures are `unresolved_not_run`: the target was not executed.
- **Authorization**: target execution `not_authorized`; independent execution approval required under RE-003; artifact hydration `not_done`; no network needed; no GitHub issues/comments/reviews/PRs created or edited; no gates changed.

## Why this is the next bounded task

`docs/TASKS.md` RE-010 (P2) asks to map dispatch tags to #115 real boundaries and distinguish agent splits from original functions. `docs/PROGRESS.md` has 7,510 RE-010 rows and 143,983 total rows, but **0 rows naming `36aec00`** and 0 naming `success converter` or `reply dispatcher`. In `research/work-items`, 892 RE-010 directories exist; 10 reference `0x36aec00` only as context, 0 directories are dedicated to this FDE, and the nearest packets leave pieces open: `RE-010-node115-action-error-replies` maps the 15 arms only as an arm map and excludes tags 3/6/8/9/12/13; `RE-010-node115-order-cancel-replies` excludes the data writers of tags 3, 4, 6, 12 and 13; `RE-010-node115-end-block-caller` and `RE-010-node115-stream-action-caller` disagree on whether `0x36aec00` takes the success value by reference or by value. The merged window registry (`research/byte-windows.json` plus 362 shards) contains **0 windows overlapping** `[0x36aec00, 0x36aef61)`.

Overlap census: the new packet path did not preexist; read-only open PR check at census found 2 open PRs (#12249, #12250), touching only `src/action-dispatch/src/outcome/user.rs`, `src/action-dispatch/src/selection.rs`, `src/action-dispatch/tests/outcome_pair_bounds.rs`, `src/node115-certificate-caller/src/timeout_lane.rs` and `src/node115-certificate-caller/tests/fold_spans_overflow.rs`; 0 packet/FDE overlap. Local branches contain no other `re010` branch besides the working branch. No GitHub issues/comments/reviews/PRs were created or edited by packet authoring and no gates changed.

## Recorded observations (from pinned evidence, not target execution)

| Item | Recorded boundary | Evidence |
| --- | --- | --- |
| FDE | `0x36aec00..0x36aef61`, `865` bytes, `199` instructions; file offset `57334784`; body SHA-256 `774a96fabe511fc9c1abca5ae3fa893e1e96d6628f5be8116c37c610d32d55a1` | `RE-010-node115-router-callers/records.json`; `RE-001-node115-fde-residual-ledger/residual.tsv` |
| Dispatch | Loads tag byte `[rsi]` at `+0x0c`, uses 15 rel32 words at `0x799db0`, jumps through the arm, stores tag at `[rdi]` (`+0x31f`, VA `0x36aef1f`) and returns `rdi`; the next word, `0x799dec`, is the first word of the jump table of the following function `0x36aef70..0x36b1562` (`lea` at `0x36aef86`), so tag 15 has no arm; read against `0x799db0` it gives `0x36aef5a`, the last byte of the `call` at `0x36aef56` | `RE-010-node115-action-error-replies/README.md`; `success-arms.tsv` |
| Callers | 12 direct callers; first-level owner samples `0x27048a0`, `0x2705280`, `0x2c70fe0`; caller ABI conflict: end-block `0x2c71250` rebuild observed by-reference while stream-action `0x27048a0` rebuild observed whole result by value; unresolved | `RE-001-node115-seven-component-closure/members.tsv`; `RE-010-node115-action-wire-owned-inventory/candidates.tsv`; `RE-010-node115-end-block-caller/README.md`; `RE-010-node115-stream-action-caller/README.md` |
| Success arms | 15 arms: tags 0/1 are vector paths via `0x3d72170`/`0x3d72990`; shared arms: 2/7 `0x36aec40` copy 20 at +1, 3/12 `0x36aec2f` copy 24 at +8, 6/8/9 `0x36aec22` copy 8 at +8; 4 `0x36aed6e` nested result word, 5 `0x36aedf1` nested result unit, 10 copy 1 at +1, 11 copy 32 at +1, 13 datetime millis plus copy 16 at +8, 14 tag only | `RE-010-node115-action-error-replies/success-arms.tsv`; `RE-010-node115-order-cancel-replies/README.md` |
| Nested error | Tags 4 and 5 test nested word at +0x10 against `0x1a2`; success stores `0x8000000000000000` at reply +8; otherwise nested error goes to copy 2 `0x46de430` with `movzx edx, dl` and is dropped by `0x3d57b80` | `RE-010-node115-action-error-replies/README.md` |
| Boundary clearance | The 15 arm targets are instruction blocks inside one original compiled FDE, not 15 original functions; child FDEs `0x3d72170`, `0x3d72990`, `0x46de430`, `0x3d57b80` and downstream JSON/MessagePack writers are outside this dispatcher packet | `RE-010-node115-action-error-replies/README.md`; `RE-010-node115-order-cancel-replies/README.md` |

Correction: this packet first recorded the word-15 destination as `0x36aef5b`, an instruction start. The target bytes at `0x799dec` (`aa51f102`) give `0x36aef5a`.

Not established here: caller ABI signature, tag-15/out-of-range runtime behavior, semantics of tags 3/4/6/12/13, nested error propagation details, output ownership, downstream writer handoff, runtime reachability.

## Snapshot evidence and target bytes

`docs/PROGRESS.md`, `research/byte-windows.json` and the `candidates.tsv` of the action-wire owned inventory are regenerated as other work lands, so `census.json` pins them as blobs of the census commit (`snapshot_commit`, `52be661f01`), not as live files. Where git history is available the verifier checks those digests and recomputes the progress and window counts from the snapshot; a shallow clone reports `snapshot_evidence_verified` 0. The other 11 evidence files stay pinned live. The counts above, including the 0 overlapping windows, describe the census commit. A window registered later is accepted only at exactly `0x36aec00..0x36aef61`.

Where the checkout holds the pinned ELF, the verifier reads the FDE extent, body digest, tag load and store, 15 table words and call sites from its bytes. The 12 callers do not use `call rel32`: each has one `call [rip+disp]` through slot `0x64e6420`, whose RELATIVE relocation (file offset `0x1492b0`) holds `0x36aec00`.

## Scope

Included: digest-pinned packet schema/plan/census/cases/records, offline verifier, 12 frozen not-run fixtures, manifest and mutation controls, overlap/census evidence. Excluded: executing or hydrating the node, disassembling new bytes, reconstructing converter/helper code, changing gates, or touching GitHub issues/comments/reviews/PRs.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-reply-dispatcher-boundary/verify_packet.py --repo-root .
python3 -m unittest tests.test_re010_reply_dispatcher_boundary_115
(cd research/work-items/RE-010-node115-reply-dispatcher-boundary && sha256sum -c MANIFEST.sha256)
```

All 12 fixtures remain `not_run` (`execution_authorized=false`). `records.json` describes the authoring checkout; in a checkout that fetched LFS the verifier accepts the target ELF only at the pinned size and SHA-256, and never runs it.
