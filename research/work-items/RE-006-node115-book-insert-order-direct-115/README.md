# RE-006 · Node #115 direct perpetual insertion (`0x5901dd0`) — corrected artifact packet

- **Work item:** `RE-006-node115-book-insert-order-direct-115`
- **Task:** `RE-006` (orderbook, issue 3915); no component gate changed.
- **Status:** **artifact-availability correction complete; shipping-ready packet** —
  the pinned node #115 `hl-node` object is recovered and hash-verified in shared
  evidence storage; the earlier i039 "artifact unavailable / failed closed at
  Phase 0" premise is historical and is superseded for future work.
- **Target identity:** Linux x86-64 node #115, **105,896,032 bytes**
  (`105896032`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Pinned FDE:** `0x5901dd0..0x5905ce9` (16,153 bytes, SHA-256
  `69712a6423044cdfd8b9a5ddf17ffa1a7c6346381471234df8aa587d04e4b2c6`);
  pinned caller/call site `0x58fc770` / `0x58fcdce`.
- **Execution boundary:** **native target execution is not-run and
  not-authorized.** All observations below are offline interpretation of ELF
  bytes by an x86-64 interpreter with explicit stubs; the target executable was
  never run natively. No keys/signing/chain/money action occurred. Shipping is
  limited to one branch push and one evidence-backed PR; no GitHub issue,
  comment, review, self-approval, merge, or deployment is authorized or
  performed.

## Artifact provenance and updated availability boundary

The repository's `artifacts/node/115/hl-node` is still the unchanged 134-byte
Git LFS pointer (SHA-256
`ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`,
Git blob `0042be9e3e16833a50e59624814a81c78dffb865`). The real object was
recovered read-only via the GitHub LFS batch endpoint by i084 and verified
independently on 2026-12-19 at:

- shared worker evidence store:
  `/opt/cairn-fleet/workspace/proj_002/i084/evidence/hl-node`
  — 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`;
- local Mac evidence copy outside this git packet:
  `/Users/stacc/cairn/cairn/proj_002/i111/evidence/hl-node`
  — same size and SHA-256.

The original i084 `lfs-batch.json` metadata file is 751 bytes with SHA-256
`7d93ff0bf0cf981395d50c73033a6b4135bd4ed0d57417199675a0f92349170b`; it is not
copied into this packet because it contains an ephemeral signed download URL.
The 105,896,032-byte binary is also not committed to git. The in-tree pointer
was never replaced and no substitute binary is used.

**Updated availability boundary:** the exact target bytes are available offline
in the shared i084 evidence store and in the local Mac evidence copy, and their
full size and SHA-256 are verified against the pinned LFS oid. Future bounded
work must verify the artifact path/digest at entry rather than repeat the
superseded "unavailable artifact" blocker. Availability of the bytes does not
authorize native execution.

## Direct `0x5901dd0` evidence recorded by i084/f105

The verbatim i084/f105 evidence bundle is preserved under `f105/` (5 files,
verified against `f105/MANIFEST.sha256`, SHA-256
`29f83fcb12a9d4818f3582f895ce78a704cb739081f9bf32b076454207dd5cbe`). Its
offline interpreter run established the direct-call ABI and exercised ten
reconstructed fixtures F01-F10:

- ABI at entry: `rdi` reply/sret slot, `rsi` scratch, `rdx` 0xe0-byte request
  buffer, `rcx`/`r8` priority dwords, `r9` exchange object, stack arg 7 journal
  Vec; return address `0x58fcdd3` from call site `0x58fcdce`; entry decodes to
  six pushes plus `sub rsp,0xe98`.
- Request offsets: `+0x08` lots, `+0x48` market flag (TIF 3/4), `+0x58`
  signed-key marker, `+0x60` limit price, `+0x68` owner prefix, `+0x98` fixed
  build field `25000`, `+0xa0` reduce-only, `+0xa1`/`+0xa2..+0xb1`
  client-id-presence/id, `+0xb2` side, `+0xc8` 20-byte owner, `+0xdc` TIF
  (0 ALO, 1 IOC, 2 GTC, 3 FrontendMarket, 4 LiquidationMarket).
- Fixtures F01-F10 cover bid/ask rest, ALO non-cross/cross, IOC non-cross,
  TIF 3/4 market execution, GTC partial fill plus rest, price improvement, and
  a two-level sweep. Full replies, fills, events/tags, final state and request
  digests are in `f105/records.json` and `f105/fixtures.json`.
- Direct-vs-pinned-caller equivalence passed for all final transitions (reply,
  fills, target event/tag prefix, book-local state excluding caller-only
  next-order-id). On rejected target returns (F04 and F05), the caller advances
  exchange next-order-id `S+0x38` by one after the return; the direct target
  leaves it unchanged. There are 8 accepted fixtures (delta 0) and 2 rejected
  fixtures (delta 1). Note: the aggregate
  `equivalence_control.caller_post_return_next_order_id` field inside verbatim
  `f105/records.json` says accepted 0 / rejected 1, which disagrees with its own
  10 per-fixture rows and `f105/direct.log`; `records.json` at the packet root
  records the verified 8 / 2 counts.
- Mutation controls: 3 named inversions all differ; of 99 conditional jumps in
  the `0x5901dd0` FDE reached by the fixtures, 34 differ, 38 stop, and 27 are
  unchanged (264 probe runs). Total base fixture instructions: 248,133.
- F01-F10 were authored/reconstructed in i084 because the digest-bound i004
  plan and original Mac-local fixture directory were absent on that worker;
  they are explicitly not claimed as the absent plan's named fixture IDs.

## Overlap and open-PR audit

Audited live against upstream `lalalune/hyperliquid-source` `main` at
`89a700c0debf20b7fa852a320c44a0d17b849f9b` on 2026-12-19 UTC:

- **Packet path:** `research/work-items/RE-006-node115-book-insert-order-direct-115`
  and its test path are absent from upstream `main`; no path or test collision.
- **RE-003 / RE-008:** zero path, test, fixture, or scope overlap. Incidental
  references only: `RE-003-pr-integration-20261103/native-review.json` lists the
  same `0x5901dd0..0x5905ce9` window in a general function-window index without
  any direct insert fixtures; `RE-008-clearinghouse-list-115` README/evidence
  mention `0x5901dd0` as a reachable callee from `0x5588d90` without any direct
  insert fixture or scope claim. Neither claims this packet path, test,
  F01-F10 fixtures, or direct insert-order scope.
- **Open PRs:** 7 open PRs at census (#12358, #12607, #12843, #12846, #12886,
  #13012, #13018); 0 changed files match the packet path, test name,
  `0x5901dd0`, `book-insert-order`, or `RE-006`. GitHub open-PR searches for
  `RE-006`, `book-insert-order`, and `0x5901dd0` each returned 0 results.
- **Existing RE-006 scaffolding:** `RE-006-node115-whole-match-call` records the
  same `0x5901dd0` FDE hash inside a whole-caller sequence; this packet is
  direct target-only `0x5901dd0` F01-F10 fixture scope, uses `replay.py` by
  reference only, and makes no duplicate whole-caller equivalence claim.

## Run / not-run and authorization boundaries

- **Run (offline only):** read-only LFS recovery and SHA-256/size verification;
  offline ELF parsing/decoding and bounded x86-64 interpreter calls into
  `0x5901dd0` with stubs from `RE-006-node115-whole-match-call/replay.py`;
  caller-equivalence and mutation controls; manifest/provenance verification;
  offline packet verifier and mutation-control unittest suite.
- **Not run / not authorized:** native execution of `artifacts/node/115/hl-node`
  or any other target executable; whole-node execution; live network writes;
  production keys, signing, chain, or money actions; other insert
  call sites/copies (`0x58f3542`, `0x58f4ff2`, `0x58f57d2`, `0x23ebea0`,
  `0x5909b30`); cancellation (`0x58e0280`); RE-003/RE-008 claims; unrelated
  risk/pre-trade paths; whole-caller matching-engine equivalence beyond the
  bounded control; GitHub issues, PR comments, reviews, self-approvals,
  merges, deployments, or any PR beyond the single authorized shipping PR.
  Separate explicit approval is required before any native target execution.
- **Distinctness:** this remains RE-006 orderbook scope, distinct from RE-003
  and RE-008. The existing `RE-006-node115-whole-match-call` scaffolding is used
  by reference only; this packet makes no duplicate whole-caller claim.
- **Disclosure:** provider `divebar`, model `deepseek-flash`, client
  `pi coding agent`.

## Files

- `README.md` — this corrected artifact/provenance record.
- `records.json` — machine-readable corrected status, provenance, f105 summary,
  answers and authorization boundaries.
- `recovery_checks.txt` — captured artifact, pointer, bundle and manifest checks.
- `f105/` — verbatim i084/f105 evidence bundle plus its `MANIFEST.sha256`.
- `verify_packet.py` — offline verifier for manifest, provenance, f105 claims,
  stale-premise removal and authorization boundaries.
- `MANIFEST.sha256` — SHA-256 manifest covering every packet file except itself.
