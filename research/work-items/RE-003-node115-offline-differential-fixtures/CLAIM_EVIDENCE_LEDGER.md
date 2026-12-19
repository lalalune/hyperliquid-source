# RE-003 node #115 fixture packet — claim-to-evidence ledger

- Work item: `RE-003-node115-offline-differential-fixtures` (bindings to `RE-003-node115-offline-differential-harness`).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Target execution status: `not-run`; captured-artifact approval status: `not-run`.
- Purpose: map every PR claim to an exact artifact digest, test, and offline command; explicitly drop or disclose claims that are not supported or not re-validated in this environment; reconcile adversarial UAT findings and scope boundaries.
- Scope: **one bounded task — RE-003 fixture identity and admission-control evidence only**. No target execution, no live network, no live data/keys, no binary transplant, no component gate change.
- Non-PR supporting context (explicitly excluded from this contribution): RE-008 consensus wire/state exploration (`f005`) and RE-006 book-transition exploration (`f007`; prior local notes). Their vectors, scripts, notes, and findings are not included in this PR packet and are not claimed as RE-003 evidence. Only the RE-003 fixture packet, its harness bindings, and the offline fixture/admission tests below belong to the bounded contribution.

## Artifact digests

| Artifact | SHA-256 |
| --- | --- |
| `research/work-items/RE-003-node115-offline-differential-fixtures/manifest.json` | `b7fddc4a2640ffb768fe4d56c7f051d72a6f444f0d9861a8fee2ddba849546a6` |
| `research/work-items/RE-003-node115-offline-differential-fixtures/fixtures/synthetic-int-sum.json` (18 B) | `f29637746eff57271eaee1310e34f7674f106c713edfb716d339672bccf82d9b` |
| `research/work-items/RE-003-node115-offline-differential-fixtures/fixtures/synthetic-int-boundary.json` (26 B) | `6a2b3e2d72e1e130dbcc300411d1c8217fc84aa69f45234217242da5ca7ef30b` |
| `research/work-items/RE-003-node115-offline-differential-fixtures/README.md` | `33fd0c159d4fe7837f6b4761fcaf2c99648fad814d49886011ceccbd08ac23d6` |
| `research/work-items/RE-003-node115-offline-differential-harness/README.md` | `7b95bc080174e6bdd9b434057f6f21990cef7bbc016e1371be28e5cfd5396725` |
| `research/work-items/RE-003-node115-offline-differential-harness/harness.py` | `4e86b72ecea8726c3dff7ec04d647c689658f783001aa7bbcddcd089a2704de2` |
| `research/work-items/RE-003-node115-offline-differential-harness/records.json` | `e1a1dd0af5be146d2f18c3c798c6bc6d70fd3447237966ef733050d1677ad6d9` |
| `tests/test_offline_differential_fixtures_115.py` | `5d243f341dd7da08a5528e4f372aa23595d3bbae15e05bb6924ca8d05c1e7bc8` |
| `research/work-items/RE-003-node115-offline-differential-protocol/README.md` | `b83569a4f3cbdbcc68b65b24615aad1d933a63df680135d4a09ca89f7532716b` |

This ledger is itself listed in `research/work-items/RE-003-node115-offline-differential-fixtures/MANIFEST.sha256`; its digest is recorded there to avoid a self-referential hash.

## Claim-to-evidence map

| Claim | Evidence artifact | Test / command | Verified result |
| --- | --- | --- | --- |
| Frozen manifest records stable ID, provenance, MIT license, format version `re003-synthetic-json-v1`, byte length, SHA-256, intended boundary, independently justified expected result, and sanitization record for both fixtures. | `manifest.json` digest above; fixtures above | `test_manifest_identity_fields_and_frozen_bytes`, `test_expected_results_are_independently_justified` | pass |
| `records.json` binds the exact manifest digest and fixture hashes and keeps target/approval status `not-run`; F1-F12 control expected/actual/reason/process-count/detail fields are verified in tests. | `records.json` digest above; `manifest_sha256` `b7fddc4a2640ffb768fe4d56c7f051d72a6f444f0d9861a8fee2ddba849546a6` | `test_records_json_binds_exact_manifest_and_fixture_hashes`, `test_host_and_target_limitations_recorded_honestly` | pass |
| One-byte fixture mutation is rejected before launch with reason `fixture_sha256_mismatch`, zero processes launched. | `records.json` F3; test | `test_one_byte_fixture_mutation_rejected_before_process_launch` | pass |
| Missing fixture is rejected before launch with reason `missing_fixture_file`, zero processes launched. | `records.json` F5; test | `test_missing_fixture_rejected_before_process_launch` | pass |
| Empty and malformed JSON fixtures are rejected before launch with reasons `empty_fixture` and `malformed_json_fixture`, zero processes launched. | `harness.py` admission; `records.json` C4/F10 | `test_empty_and_malformed_fixture_rejected_before_process_launch` | pass |
| Oversized fixture is rejected from stat size before open; if stat is stale/raced, admission requests at most `max_fixture_bytes + 1` bytes and returns `oversized_fixture`, zero processes launched. | `records.json` F10; test | `test_oversized_fixture_rejected_before_full_read` | pass |
| Target/source hash change, independent-build hash change, and changed fixture hash are rejected before launch with `target_sha256_mismatch`, `independent_sha256_mismatch`, and `fixture_sha256_mismatch`, zero processes launched. | `harness.py` admission; test | `test_independent_hash_and_fixture_change_rejected_before_launch` | pass |
| Forbidden env key (`GITHUB_TOKEN`) and unapproved/altered normalization masks are rejected before launch, zero processes launched. | `records.json` F6; test | `test_forbidden_env_and_mask_controls_rejected_before_process_launch` | pass |
| Environment policy is deny-by-default against the reviewed allowlist (`LC_ALL`, `TZ`, `PATH`), rejecting bare `TOKEN`/`SECRET`/`PASSWORD`/`PROXY` and mixed-case/other unreviewed names, zero processes launched. | `records.json` F9; test | `test_forbidden_env_deny_by_default_allowlist_covers_bare_names` | pass |
| Captured-artifact approval gate stays `not-run` for an arbitrary captured digest, for the copied real visor digest `89338207...12e31` outside `artifacts/`, for the node #115 artifact path, and for the actual node #115 digest branch on a path outside `artifacts/`, zero processes launched. | `records.json` F4/C10; `harness.py` `CAPTURED_ARTIFACT_HASHES` | `test_captured_artifact_approval_gate_stays_not_run`, `test_captured_artifact_gate_bound_to_node115_digest_and_path`, `test_copied_visor_digest_outside_artifacts_refused_without_approval` | pass (offline mocked admission) |
| Provenance visor digest `89338207...12e31` replaces the former wrong hard-coded digest and is refused path-independently without an approval record; the old wrong digest is absent from code and tests. | `harness.py` `VISOR_SHA256`/`CAPTURED_ARTIFACT_HASHES` | `test_visor_provenance_digest_is_bound`, `test_copied_visor_digest_outside_artifacts_refused_without_approval` | pass (offline mocked admission) |
| Memory and process-count rlimits (`RLIMIT_AS`, `RLIMIT_NPROC`) are declared and applied alongside CPU/FSIZE/NOFILE, and `ExecutionApproval` must bind exact command, args, `/scratch`, and limits. | `harness.py` `expected_limits`, `apply_process_limits`, `_approval_matches` | `test_memory_and_process_count_rlimits_declared_and_applied`, `test_execution_approval_requires_command_args_scratch_limits` | pass (static/mocked) |
| Admission fails closed with explicit `no_sandbox:...` blockers on unsupported/no-bwrap hosts, and `--self-test` reports `blocked_no_sandbox` with 0/0 controls and zero process launches. | `records.json` F7/F8; `harness.py` `sandbox_preflight_blockers`, `run_self_test` | `test_admission_fails_closed_with_explicit_no_sandbox_reason`, `test_self_test_reports_blocked_no_sandbox_without_claiming_execution` | pass |
| Concrete host/target limitations (arm64/no-bwrap host, LFS-pointer/unhydrated target, `git-lfs` absent, no executable validation) are recorded in `manifest.json` and `records.json`. | `manifest.json` `validation_environment`; `records.json` `host_validation` | `test_host_and_target_limitations_recorded_honestly` | pass |
| Manifest verification enforces exact recursive packet file-set equality (rejecting unlisted/extra files, missing entries, duplicates, traversal, symlinks) and recursive text-only scanning rejects ELF/Mach-O/NUL/non-UTF-8/control bytes even in unlisted files. | `MANIFEST.sha256` entries; test scan; offline scan | `test_unlisted_extra_file_rejected_and_all_files_scanned_for_binary`, `test_manifests_verify_and_packet_is_text_only` | pass |
| `CLAIM_EVIDENCE_LEDGER.md` artifact digest table matches every current cited file digest, and the ledger is listed in the packet manifest. | ledger table itself; `MANIFEST.sha256` | `test_claim_evidence_ledger_digest_table_matches_current_artifacts` | pass |
| Both `MANIFEST.sha256` files verify exactly. | both `MANIFEST.sha256` files | `shasum -a 256 -c MANIFEST.sha256` in each packet dir | pass |
| Scope stays one bounded RE-003 task with RE-008 and RE-006 exploration explicitly non-PR supporting context only. | this ledger scope section; packet README; PR body | offline scope review / no RE-008 or RE-006 files under the RE-003 packet (asserted by `test_claim_evidence_ledger_digest_table_matches_current_artifacts`) | pass |
| Single-blocker isolation reasons preserve the upstream `tests/test_offline_differential_harness_115.py` contract (`missing_isolation_facility:bwrap`), while multiple blockers use the explicit `no_sandbox:` prefix; legacy `ExecutionApproval` constructors without the envelope remain source-compatible but are refused. | `harness.py` `isolation_failure_reason`, `ExecutionApproval` defaults, `_approval_matches` | `test_single_isolation_blocker_preserves_legacy_reason`, `test_legacy_execution_approval_without_envelope_is_refused` | pass (offline; upstream self-test still needs Linux x86-64 + bwrap) |

## Commands and raw outcomes

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_offline_differential_fixtures_115.py -v
# Ran 24 tests ... OK

(cd research/work-items/RE-003-node115-offline-differential-fixtures && shasum -a 256 -c MANIFEST.sha256)
# README.md: OK; CLAIM_EVIDENCE_LEDGER.md: OK; manifest.json: OK; fixtures/...: OK

(cd research/work-items/RE-003-node115-offline-differential-harness && shasum -a 256 -c MANIFEST.sha256)
# README.md: OK; harness.py: OK; records.json: OK

PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-003-node115-offline-differential-harness/harness.py --self-test
# self_test_status: blocked_no_sandbox; controls_passed: 0; controls_total: 0; target_execution_status: not-run; exit 3
```

All raw outcomes above are reproducible locally with the listed commands and require no network or executable target. Durable delivery logs/PR metadata are maintained with the local submission packet outside this repository and are not claimed as committed PR-packet artifacts; this ledger covers only in-repository evidence and digests. Upstream `tests/test_offline_differential_harness_115.py` (absent from the partial snapshot, fetched from upstream `main`) was also checked: the single-blocker reason contract passes under an x86-64 mock; its full sandbox self-test assertion cannot run on this arm64/no-bwrap host (the unmodified baseline fails here too) and remains unvalidated.

## Disposition of adversarial UAT findings (prior local review)

| Finding | Disposition | Evidence / residual limitation |
| --- | --- | --- |
| V1 high — wrong hard-coded visor digest, copied visor admitted | Fixed in code/tests; old wrong digest dropped | `harness.py` binds provenance digest `89338207...12e31`; `test_visor_provenance_digest_is_bound` and `test_copied_visor_digest_outside_artifacts_refused_without_approval` pass. Static/mocked only: `provenance/artifacts.json` is absent from this snapshot and no executable validation was performed. |
| V2 medium — node #115 gate test only exercised artifact-path branch | Fixed | `test_captured_artifact_gate_bound_to_node115_digest_and_path` now also mocks `sha256_file` to return the node #115 digest for a path outside `artifacts/` and asserts `not-run`; this is a mocked digest branch, not hydrated target bytes. |
| V3 medium — unlisted files ignored by manifest/text scan | Fixed in tests/helpers | `verify_sha256_manifest` enforces exact recursive file-set equality; `scan_packet_files_text_only` scans every file including unlisted ones; `test_unlisted_extra_file_rejected_and_all_files_scanned_for_binary` and `test_manifests_verify_and_packet_is_text_only` pass. |
| V4 medium — PR body/branch missing; ledger claim unsupported | Reconciled for offline packaging | This PR packet claims no external submission-workspace artifact: its in-repo branch/commit contains the exact text-only fixture packet, harness changes, and offline tests, verified by re-applying the patch to a clean `main`-equivalent baseline and re-running all offline tests and both MANIFEST checks. Local PR body/evidence/log delivery files live outside the repository and are not part of the PR diff. The local baseline is a synthesized partial snapshot whose touched baseline files byte-match upstream `main`; no GitHub issue/PR/comment action was taken. |
| V5 low/medium — bare TOKEN/SECRET/PASSWORD/PROXY accepted | Fixed | `_is_forbidden_env_key` is deny-by-default against `LC_ALL`/`TZ`/`PATH`; `test_forbidden_env_deny_by_default_allowlist_covers_bare_names` and F9 record pass. |
| V6 low — edge branches, records details, ledger table untested; oversized read before size check; host self-test unverifiable | Fixed in offline tests, residual limitations disclosed | `empty_fixture`/`malformed_json_fixture`/`oversized_fixture`/independent-hash tests, F1-F12 field checks, and ledger digest-table verification all pass; oversized is stat-checked before open and bounded-read to `max_fixture_bytes + 1`. Full sandbox self-test not re-run (no x86-64/bwrap); upstream `tests/test_offline_differential_harness_115.py` is absent from the partial snapshot (present on upstream `main`; single-blocker reason contract verified under an x86-64 mock), so C1-C10 are upstream-recorded only. |

## Dropped, falsified, or explicitly non-claimed statements

1. **No captured executable execution.** Node #115 and the visor were not executed; `target_execution_status` and `captured_artifact_approval_status` remain `not-run`.
2. **Former wrong visor digest is falsified/dropped.** The old hard-coded `b779b44d...44f4d` is explicitly not a valid provenance digest and is absent from current code/tests; it is replaced by the recorded provenance digest `89338207...12e31`. Because `provenance/artifacts.json` is absent here, the replacement is bound from recorded upstream provenance and is not re-derived from a hydrated artifact.
3. **No real sandbox isolation validation on this host.** Host is macOS arm64 with Python 3.9.6 and no `bwrap`; fixture tests mock x86-64/bwrap admission paths only and launch zero processes. `harness.py --self-test` returns `blocked_no_sandbox` (exit 3, 0/0 controls); the historical C1-C10 sandbox results in `records.json` are upstream-recorded, not re-validated here. The upstream `tests/test_offline_differential_harness_115.py` module is absent from this partial snapshot but exists on upstream `main`; only its single-blocker reason contract was compatibility-checked under an x86-64 mock, and its sandbox self-test assertion fails on this host exactly as on baseline. The full sandbox self-test requires Linux x86-64 + bubblewrap and is not claimed.
4. **Visor digest remediation is static/mocked only.** `harness.py` binds the real recorded provenance visor digest `89338207...12e31` and tests path-independent refusal of a copied file with that digest; no executable validation is claimed.
5. **Other adversarial misses are addressed in code/tests but not executable-validated.** Expanded C3/C4 controls (wrong independent/source hash, changed fixture, missing/malformed/empty/oversized fixture), deny-by-default env allowlist, memory/process rlimits, and complete `ExecutionApproval` binding are present in `harness.py`/tests; real bwrap/seccomp/namespace isolation remains unvalidated here.
6. **Packaging remains `non-ui`, not `docs`-only.** The contribution includes harness code, fixture manifest/records, and tests.
7. **No target behavior, equivalence, or component gate claim.** No function/component gate is advanced and `research/progress.json` is unchanged.
8. **No live network, live data, keys, credentials, or binary transplant.** Fixtures are newly authored synthetic UTF-8 text; no network or chain action was performed.
9. **No GitHub issue, PR comment, self-approval, merge, or release action.** Local PR text and delivery logs are maintained outside the repository for a future fork `develop`-targeted contribution; submission remains offline. A local branch, commit, and patch were produced offline from a synthesized partial baseline snapshot whose touched files byte-match upstream `main`; no GitHub push, PR-open, issue, or comment action was performed.
10. **RE-008 and RE-006 are non-PR supporting context.** Their explorations and evidence are not part of this bounded RE-003 contribution and are not included in the packet, PR claims, or tests.
11. **Residual unresolved adversarial items are disclosed, not solved here.** `tests/test_offline_differential_harness_115.py` is absent from the provided partial snapshot (it exists on upstream `main`; its single-blocker reason contract was verified under an x86-64 mock, but its full sandbox self-test assertion cannot run on this arm64/no-bwrap host, as on baseline), so upstream C1-C10 sandbox results are upstream-recorded only; `provenance/artifacts.json` is absent, so visor digest `89338207...12e31` is bound from recorded upstream provenance rather than re-derived from a hydrated artifact; no hydrated node #115 or visor bytes exist in this snapshot; no real bwrap/seccomp/namespace run occurred; and `harness.py` remediations are covered by static/mocked tests only. None of these is claimed as validated.
