# RE-007: node #115 multi-user auto-deleveraging ranking loop (`0x446c200`) boundary

- **Task / component:** RE-007, `risk` (Clearinghouses and risk, #3916).
- **Bounded question:** What exact state layout, unit convention, candidate ordering,
  deficit-budget updates, helper calls, and unknown branches govern the node #115
  multi-user auto-deleveraging loop at `0x446c200` (24,065 bytes)?
- **Target release and full SHA-256:** Linux x86-64 node #115,
  `artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source/reference commit:** `25c55fd3c2f99d70984c6934ba8aa517ee2ea7c7`.
- **Claim status:** observation for queue, census, evidence-file hashes, and artifact
  pointer facts; inference for the frozen case questions; `unresolved_not_run` for
  target behavior.
- **Scope included:** static justification from `docs/TASKS.md` RE-007 and
  `docs/PROGRESS.md`; overlap census against existing RE-007 work items and open PRs;
  12 digest-pinned frozen fixture questions; offline manifest/schema/mutation controls.
- **Scope excluded:** target or emulator execution, LFS hydration/download,
  reconstruction of `0x446c200` bytes or helpers, complete ADL, gate credit, and any
  GitHub issue, comment, or PR edit.

## Why this is the next bounded task

`docs/TASKS.md` row RE-007 (P1) asks for explicit price/size/wei units, one margin or
liquidation path, all called helpers, and unknown branches. It is distinct from
RE-003/RE-004/RE-005/RE-006/RE-008. The node #115 inventory already identifies
`0x446c200` as auto-deleveraging with first-party clearinghouse panic Locations, but
the current catalogue has **2,163 RE-007 rows and 0 rows naming `0x446c200`/`446c200`**,
and the function has **no registered byte window**.

Existing packets do not cover this loop:

- `RE-007-node115-risk-function-inventory` maps `0x446c200` (24,065 B) as
  `confirmed-location` (`clearinghouse.rs:1832` / `1903`) and leaves it open.
- `RE-007-node115-risk-adl-slice-drop` matches only the 60-byte slice destructor
  `0x3da3bd0..0x3da3c0c` called from `0x44713b0` inside `0x446c200`; it excludes the
  caller's remaining code.
- `RE-007-node115-liquidation-bole-and-block-lifecycle` explicitly names the full
  multi-user ADL ranking loop inside `0x446c200` as a remaining unknown.
- `RE-007-node115-position-rank`, `...-risk-rank-collect`, and `...-risk-rank-scan`
  concern the separate single-position rank function `0x446b840`, not `0x446c200`.

At census time there were four open PRs (`#12044`, `#12045`, `#12051`, `#12052`), none
for ADL/ranking/`0x446c200`; no GitHub issue, comment, or PR was created or edited.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-007-node115-adl-multiuser-ranking-boundary/verify_packet.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_re007_adl_multiuser_ranking_boundary_115
(cd research/work-items/RE-007-node115-adl-multiuser-ranking-boundary && sha256sum -c MANIFEST.sha256)
```

The verifier works from an isolated copy of the packet without the repository. When
run inside the repository it also checks the nine pinned evidence-file hashes, confirms
no registered byte window contains `0x446c200`, and validates the artifact as the
pinned Git LFS pointer. It rejects any mismatched ELF, wrong LFS oid/size, or other bytes.

## Evidence

- `census.json` pins source hashes and records 2,163 RE-007 progress rows, 0 naming
  `0x446c200`, 1 auto-deleveraging row, 7 liquidation rows, 29 backstop rows, 3 deficit
  rows, 4 ADL rows, and 5 rank rows. It records 359 RE-007 work items, 9 directories / 18
  files mentioning `0x446c200`, 0 rank-loop items, and 0 overlapping open PRs.
- `plan.json` freezes 12 hypotheses/questions and the separate execution prerequisites.
- `cases.json` and `records.json` record all 12 fixtures as `not_run`, with zero outputs
  or claimed observations.
- `README.md`, `plan.json`, `census.json`, `cases.json`, `records.json`, `checks.txt`,
  and `verify_packet.py` are pinned by the 7-entry `MANIFEST.sha256`.

## Implementation and comparison

No target behavior is compared or reconstructed in this packet. The only executable
artifact is `verify_packet.py`, which checks manifest bytes, JSON schemas, pinned target
identity, the forbidden-overlap census, and the frozen not-run/authorization state. Its
offline unittest exercises manifest byte mutation, semantic census/case/digest/auth
mutations, fake-ELF and wrong-LFS rejection, and standalone packet verification.

## Results and limitations

- `12/12` frozen fixtures remain `not_run`; `0` passed, `0` failed, `0` executed.
- In this checkout `artifacts/node/115/hl-node` is a 134-byte Git LFS pointer
  (`ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`), declaring the
  pinned target oid/size but not containing the executable bytes.
- Target execution is **not_authorized**; separate RE-003 protocol approval and artifact
  hydration are required before any run. Gate effect: none.

Next concrete question: when the pinned artifact and execution approval are available,
what exact state layout, units, comparison order, helper sequence, and branches govern
the `0x446c200` candidate loop from input to residual output?
