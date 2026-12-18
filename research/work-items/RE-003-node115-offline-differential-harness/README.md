# RE-003: offline differential admission & bubblewrap isolation controller

- Component: cross-component harness infrastructure (RE-003); no component gate requested.
- Target: Linux x86-64 node #115, 105,896,032 bytes; SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Target execution status: **`not-run`**. Neither `artifacts/node/115/hl-node` nor `artifacts/visor/captured/hl-visor` was executed by this work item.
- Protocol: `research/work-items/RE-003-node115-offline-differential-protocol` (design-only packet; this separate packet is the controller implementation).
- Claim status: observation / admission-control verification against harmless ephemeral synthetic stubs only; no real sandbox execution was validated on this host.

## Host and target limitations (confirmed on this host)

- **Host**: macOS/Darwin 25.4.0 `arm64`, Python 3.9.6, `bwrap` absent (`shutil.which("bwrap") is None`).
- **Fail-closed admission**: `admit_case` evaluates architecture and bubblewrap availability deterministically and returns `("failed", "no_sandbox:unsupported_arch:arm64,missing_isolation_facility:bwrap", ...)` on this host before any process launch. It never falls back to unsandboxed host execution. A single missing prerequisite preserves the original upstream reason string (`missing_isolation_facility:bwrap` / `unsupported_arch:<arch>`); multiple simultaneous blockers are reported under the `no_sandbox:` prefix.
- **Self-test honesty**: on a host without the sandbox prerequisites, `harness.py --self-test` returns a structured `self_test_status: "blocked_no_sandbox"` summary with `controls_passed: 0`, `controls_total: 0`, `sandbox_available: false`, `target_execution_status: "not-run"`, and exits non-zero (`3`) instead of raising `FileNotFoundError`; it refuses to overwrite `records.json`.
- **Target artifact not hydrated**: in the full checkout `artifacts/node/115/hl-node` is a 134-byte Git LFS pointer (`oid sha256:a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, size 105,896,032; on-disk SHA-256 `ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`), `git-lfs` is unavailable, and this partial snapshot has no `artifacts/` directory. No hydrated target bytes were available in this environment.
- **No executable validation claim**: no captured node #115 or visor executable was run; offline tests mock x86-64/bwrap admission prerequisites and launch zero processes. Sandbox/seccomp/namespace behavior remains upstream-recorded only and was not re-validated here.

## What this packet implements

`harness.py` implements the fail-closed admission, isolation, and comparison controller required by `RE-003-node115-offline-differential-protocol`:

1. **Admission gate (`admit_case`)**:
   - Evaluates isolation prerequisites (`x86_64` architecture and executable `bwrap`) deterministically and fails closed with an explicit `no_sandbox:...` reason; `sandbox_preflight_blockers` returns the ordered blocker list, and `execute_case` records outcome `failed` with no runs when blocked.
   - Verifies exact SHA-256 digests of target executable, independent build, and fixture before starting any process.
   - Validates fixture existence, non-empty size, bounded maximum byte limit (stat before bounded read), and declared format (`utf8`, `json`, `bytes`).
   - Uses a deny-by-default environment allowlist (`LC_ALL`, `TZ`, `PATH` only), rejecting any other credential/token/secret/proxy variable including bare names.
   - Rejects any normalization mask absent from or altered relative to the reviewed allowlist.
   - Enforces the **separate execution-approval gate**: any path resolving inside `artifacts/` or any target/independent digest in `CAPTURED_ARTIFACT_HASHES` (node #115 and provenance visor digest `89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31`) is hard-refused with terminal outcome `not-run` unless an explicit `ExecutionApproval` matches the exact bounded question, target/fixture hashes, policy, `approved_by`, command, argv, `/scratch` path, and complete resource-limit envelope.
2. **Isolation runner (`run_isolated`)**:
   - Launches each bounded case inside `bubblewrap` (`bwrap --unshare-all --new-session --die-with-parent --seccomp <fd>`), isolating user, mount, PID, IPC, UTS, network, and cgroup namespaces.
   - Installs a classic BPF x86-64 seccomp filter (`--seccomp`) returning `EPERM` on `socket(41)`, `socketpair(53)`, `clone(56)`, `fork(57)`, `vfork(58)`, `ptrace(101)`, `mount(165)`, `umount2(166)`, `unshare(272)`, `setns(308)`, and `clone3(435)`.
   - Clears the host environment (`--clearenv`), passes only the declared allowlist, binds `/usr` and `/input` read-only, provides an ephemeral per-run `/scratch` directory, enforces `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`, output-byte caps, and kills the entire process group on wall-clock timeout.
   - Flags any non-zero exit, timeout, signal, output-cap breach, or undeclared file write inside `/scratch` as `failed` (never `match`).
3. **Comparison & terminal outcomes (`execute_case`)**:
   - Uses exclusively the 5 RE-003 outcomes: `match`, `mismatch`, `rejected`, `failed`, `not-run`.
   - Preserves raw stdout/stderr bytes and SHA-256 digests; never masks exit status, errors, or unapproved differences.

## Upstream self-test record (not re-run in this packet)

`records.json` records the upstream controller self-test on Linux x86-64 with `bubblewrap 0.13.1` against harmless synthetic Python stubs. The self-test requires x86-64 plus `bwrap` and was not re-run in the current macOS arm64 / no-bwrap environment; offline tests below mock x86-64/bwrap admission and do not exercise real sandbox isolation or execute any process. Current controller controls C11/C12 (captured visor digest binding and approval-record completeness) are static invariants not present in the historical upstream record table below.

| Control | Expected | Actual |
| --- | --- | --- |
| `C1_valid_deterministic_match` | `match` | `match` |
| `C2_repeatability_byte_for_byte` | `match` (identical SHA-256) | `match` |
| `C3_wrong_hash_rejected` | `rejected` (0 processes launched) | `rejected` |
| `C4_invalid_and_oversized_fixture_rejected` | `rejected` (0 processes launched) | `rejected` |
| `C5_socket_denied_seccomp` | `failed` (`EPERM` on `socket`) | `failed` |
| `C6_write_outside_scratch_denied` | `failed` (`EROFS` on `/input`) | `failed` |
| `C7_spawn_and_timeout_denied` | `failed` (`EPERM` on spawn + timeout kill) | `failed` |
| `C8_value_mismatch_preserved` | `mismatch` (raw `42` vs `43`) | `mismatch` |
| `C9_unapproved_mask_rejected` | `rejected` (0 processes launched) | `rejected` |
| `C10_captured_node115_approval_gate` | `not-run` (0 processes launched) | `not-run` |

## Frozen fixture identity packet

`research/work-items/RE-003-node115-offline-differential-fixtures/` freezes two new
synthetic UTF-8 JSON fixtures and a `manifest.json` carrying stable IDs,
provenance/license, format version, byte length, SHA-256, intended boundary,
independently justified expected result, sanitization record, and explicit
host/target validation limitations. `records.json` binds the exact manifest and
fixture hashes, records the `no_sandbox` fail-closed host evidence (F7),
self-test blocked summary (F8), and hardening controls F9-F12 (deny-by-default env
allowlist, stat-first/bounded-read oversized fixture rejection, exact manifest
file-set equality, and recursive binary scan including unlisted files). Offline
tests verify that a one-byte fixture mutation, a missing/empty/malformed/oversized
fixture, forbidden environment keys, and unapproved/altered normalization masks
are rejected before process launch while captured artifacts remain `not-run`
(including for the node #115 digest/artifact path and the copied real visor
digest). No executable, network, live data, keys, or binary transplant is included.

## Reproduction

```sh
# Fixture-identity and fail-closed host portability tests (runs offline on this host, zero process launch):
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_offline_differential_fixtures_115.py -v
(cd research/work-items/RE-003-node115-offline-differential-harness && shasum -a 256 -c MANIFEST.sha256)
(cd research/work-items/RE-003-node115-offline-differential-fixtures && shasum -a 256 -c MANIFEST.sha256)

# Self-test on this host returns blocked_no_sandbox with exit 3 and launches zero processes:
# PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-003-node115-offline-differential-harness/harness.py --self-test

# Full sandbox self-test requires Linux x86-64 + bubblewrap; NOT run or validated here.
```

Claim-to-evidence mapping, adversarial UAT V1-V6 disposition, and dropped/disclosed claims: `research/work-items/RE-003-node115-offline-differential-fixtures/CLAIM_EVIDENCE_LEDGER.md`. RE-008 consensus and RE-006 book-transition explorations are non-PR supporting context only and are not part of this bounded RE-003 contribution.

## Limitations

- Requires Linux x86-64 with unprivileged `bubblewrap` (`bwrap`) and seccomp-BPF enabled. On any host missing either prerequisite, `admit_case` fails closed with an explicit `no_sandbox:...` reason and never falls back to host execution; on this macOS arm64 / no-bwrap host the reason is `no_sandbox:unsupported_arch:arm64,missing_isolation_facility:bwrap`.
- Validates the controller's admission logic only against harmless synthetic stubs. Legacy `ExecutionApproval` constructors without the declared command/args/scratch/limits envelope remain source-compatible but are refused (`not-run`). No captured node #115 or visor executable was run, no target behavior is claimed, no real sandbox isolation was re-validated in this environment, and no component gate in `research/progress.json` is flipped.
- The target artifact is not hydrated here: the full checkout path is a Git LFS pointer (on-disk SHA-256 `ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`) and `artifacts/` is absent from this partial snapshot; no `make verify` or executable digest check against hydrated target bytes was performed.
- Packaging remains `non-ui`, not `docs`-only, because this packet includes code/tests.
- Upstream `tests/test_offline_differential_harness_115.py` is absent from the provided partial snapshot but exists on upstream `main`; it was fetched for compatibility checking. Its single-blocker `missing_isolation_facility:bwrap` contract is preserved (`test_single_isolation_blocker_preserves_legacy_reason`), while its full sandbox self-test assertion cannot run on this non-x86_64/no-bwrap host (baseline fails here too) and remains unvalidated here; the historical C1-C10 table is upstream-recorded only.
