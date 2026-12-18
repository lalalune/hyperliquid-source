# RE-003 node #115 frozen synthetic fixture identity packet

- Work item: `RE-003-node115-offline-differential-fixtures`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: fixture identity/admission evidence only. Captured node and visor execution remains **`not-run`**; no target executable, live network, live data, keys, or binary transplant is included or executed.
- License: MIT (new synthetic fixtures and documentation).

## Files

- `manifest.json`: frozen fixture identity manifest binding each fixture's stable ID, provenance/license, format version, byte length, SHA-256, intended boundary, independently justified expected result, and sanitization record.
- `fixtures/synthetic-int-sum.json`: 18-byte synthetic UTF-8 JSON `{"a": 40, "b": 2}` with independently justified expected output `42`.
- `fixtures/synthetic-int-boundary.json`: 26-byte synthetic UTF-8 JSON `{"a": 2147483647, "b": 1}` with independently justified expected output `2147483648`.
- `CLAIM_EVIDENCE_LEDGER.md`: claim-to-evidence mapping for every PR claim with exact digests, commands, and explicitly dropped/disclosed non-claims.
- `MANIFEST.sha256`: SHA-256 digests of this README, `manifest.json`, `CLAIM_EVIDENCE_LEDGER.md`, and both fixture files.

`research/work-items/RE-003-node115-offline-differential-harness/records.json` binds to the exact `manifest.json` digest and every fixture's stable ID/path/format version/byte length/SHA-256, and records the offline fixture-identity controls including the one-byte mutation rejection.

## Host and target limitations

- **Validation host**: macOS/Darwin 25.4.0 `arm64`, Python 3.9.6, `bwrap` absent. Admission is fail-closed with explicit reason `no_sandbox:unsupported_arch:arm64,missing_isolation_facility:bwrap`; the controller `--self-test` returns a structured `blocked_no_sandbox` summary (0/0 controls) and launches zero processes.
- **Target artifact not hydrated**: in the full checkout `artifacts/node/115/hl-node` is a 134-byte Git LFS pointer (oid `sha256:a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, size 105,896,032; on-disk SHA-256 `ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`), `git-lfs` is unavailable, and this partial snapshot has no `artifacts/` directory. No hydrated target bytes were available.
- **No executable or sandbox validation**: offline tests mock x86-64/bwrap admission prerequisites and launch zero processes; no captured node #115 or visor execution, no target behavior, and no real sandbox isolation validation is claimed.

## Offline verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_offline_differential_fixtures_115.py -v
(cd research/work-items/RE-003-node115-offline-differential-fixtures && shasum -a 256 -c MANIFEST.sha256)
(cd research/work-items/RE-003-node115-offline-differential-harness && shasum -a 256 -c MANIFEST.sha256)
```

The tests verify:

1. Manifest schema, required identity/provenance/sanitization/expected-result fields, target digest binding, and frozen byte length/SHA-256 matches.
2. `records.json` binds the exact manifest digest and fixture hashes, with `target_execution_status` and captured-artifact approval status both `not-run`.
3. A one-byte mutation of a frozen fixture (`fixture_sha256_mismatch`), a changed fixture hash, empty or malformed JSON fixtures (`empty_fixture`, `malformed_json_fixture`), and an oversized fixture (`oversized_fixture`, rejected from stat size before opening and bounded to `max_fixture_bytes + 1` on read) are rejected by admission with zero processes launched.
4. A missing fixture is rejected (`missing_fixture_file`) by admission with zero processes launched.
5. Target/source and independent-build SHA-256 changes are rejected (`target_sha256_mismatch`, `independent_sha256_mismatch`) before launch with zero processes launched.
6. Forbidden environment keys (deny-by-default allowlist covering bare `TOKEN`/`SECRET`/`PASSWORD`/`PROXY` and mixed-case variants) and unapproved/altered normalization masks are rejected by admission with zero processes launched.
7. The captured-artifact approval gate stays `not-run` without a matching `ExecutionApproval`, both for the node #115 artifact path and for the actual node #115 digest branch on a path outside `artifacts/`, as well as for the real captured visor digest, with zero processes launched.
8. Admission fails closed across platforms with an explicit `no_sandbox:...` reason and zero processes launched, and `--self-test` on this host reports `blocked_no_sandbox` with 0/0 controls rather than claiming sandbox execution.
9. Concrete host/target limitations (arm64/no-bwrap host, LFS-pointer/unhydrated target, `git-lfs` absent, no executable validation) are recorded in `manifest.json` `validation_environment` and `records.json` `host_validation`.
10. `records.json` F1-F12 controls are checked field-by-field (including F1/F2 match, F5 missing-fixture reason, F6 forbidden-env/mask reasons, F9-F12 hardening controls), and the `CLAIM_EVIDENCE_LEDGER.md` artifact digest table is parsed and verified against current files.
11. Both `MANIFEST.sha256` files enforce exact recursive packet file-set equality (rejecting unlisted/extra files) and every packet file is scanned as UTF-8 text with no ELF/Mach-O/executable bytes, NULs, or binary transplant.

## Scope and evidence reconciliation

`CLAIM_EVIDENCE_LEDGER.md` maps each PR claim to its exact artifact hash, test, and command, records the disposition of adversarial UAT findings V1-V6, and explicitly drops or discloses non-claimed or unvalidated statements, including the falsified former visor digest, the absence of executable/sandbox validation on this host, the unhydrated LFS-pointer target, and the fact that harness remediations are covered only by offline static/mocked tests. RE-008 consensus and RE-006 book-transition exploration materials are explicitly designated non-PR supporting context only; no RE-008/RE-006 files, vectors, scripts, or claims are included in this single bounded RE-003 contribution.

## Limitations

This packet freezes fixture identities and admission controls only. It does not execute node #115 or the visor, does not claim target behavior, does not supply the separately approved isolated harness execution, does not validate real sandbox/seccomp isolation on this host, and does not change any component gate. `harness.py`/`records.json` record the visor-provenance digest binding, complete `ExecutionApproval` binding (command/args/scratch/limits), memory/process-count rlimits, deny-by-default env allowlist, and expanded C3/C4/F7-F12 admission/hardening controls; these are covered by offline static/mocked tests only and are not executable/sandbox-validated here.
