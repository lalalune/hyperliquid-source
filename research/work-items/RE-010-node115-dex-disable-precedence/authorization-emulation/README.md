# RE-010 #3920: Does `authorize_hip3_action` match the #115 deploy dispatcher's authorization stage?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `637448244ec91ae03d963a90d14a551e342ac195`.
  No reference source was used.
- Claim status:
  - Observation: the records in [`oracle.tsv`](oracle.tsv). Each one comes from
    running the dispatcher `0x2c47660` from its real entry in the shared offline
    interpreter `tools/x86_115.py`. The interpreter only reads the ELF; the
    captured node is never executed.
  - Inference: the action names given to raw tags and selector bytes (they
    follow the `Hip3DeployAction` tag order of the sub-deployer packets), and
    the source names of the containers.
  - The Rust result is independently written and only compared with the oracle.
- Scope included: emulated validation of the two landed changes `ae77d8c58`
  (four-state quote-token migration admission) and `94a1b61b7` (the disabled
  byte is checked before permissions, RegisterAsset included). It covers every
  raw tag 0..=17 of the dispatcher (raw 17 with all eight hip3Star sub-tags),
  Main and HIP-3 rows, disabled bytes 0..=3, and four caller kinds.
- Scope excluded:
  - the payload stages' own checks and the DEX resolution they perform;
  - the RegisterAsset creation route (word +8 other than 2^63);
  - the B-tree form of the sub-deployer map;
  - everything after the authorization join `0x2c485b2`;
  - any progress gate.

## Answer

Yes. All 1,152 records that name a `Hip3DeployAction` give the same result in
`DexRegistry::authorize_hip3_action` as in #115. The other 48 records are raw
tag 11, which names no action; they follow the owner-only rule below. With the
registry as it was before `94a1b61b7`, the replay fails at its first
RegisterAsset record on a user-disabled row: Rust returns
`UnauthorizedDeployer`, while #115 returns status `0x178`.

Observed order of checks (all statuses are R13W at the error join):

| step | code | result |
| --- | --- | --- |
| 1. payload stage | arm per raw tag, table `0x60a7a8` | stage error |
| 2. Main row | `0x2c48375`: row +0x378 == 2^63 | `0xf3` for CL `0x17`, else `0xf4` |
| 3. disabled byte | `0x2c48356`: AL bit 0 set, HIP-3 row, byte +0x468 != 0 | `0x178` |
| 4. owner | `0x2c4839a`: 20 bytes at schema+0x70 equal the caller | authorized |
| 5. owner-only selector | `0x2c483d7`: CL == `0x17` | `0xf3` |
| 6. membership | `0x469e170(schema+0x50, caller, CL)` | authorized, or `0xf4` |

Raw 16 (MigrateDexQuoteToken) takes its own route instead of steps 2–3:

| condition | target | result |
| --- | --- | --- |
| row +0x378 == 2^63 (Main) | `0x2c47ceb` | `0x156` |
| byte +0x468 = 0 | `0x2c48109` | `0xf0` "perp DEX not disabled" |
| byte +0x468 = 1 | `0x2c481aa` | steps 4–6 with CL `0x15` |
| byte +0x468 = 2 | `0x2c48156` | `0x178` |
| byte +0x468 = 3 | `0x2c48160` | `0xf0` "perp DEX already migrated" |

Selector byte CL per raw tag (captured at the first check):

| raw | CL | raw | CL | raw | CL |
| --- | --- | --- | --- | --- | --- |
| 0, 1 | `0x08` RegisterAsset | 7 | `0x0e` SetOpenInterestCaps | 13 | `0x11` SetDeployerFees |
| 2 | `0x09` SetOracle | 8 | `0x0f` SetFundingMultipliers | 14 | `0x13` DisableDex |
| 3 | `0x0c` HaltTrading | 9 | `0x12` SetFundingInterestRates | 15 | `0x14` SetPerpAnnotation |
| 4 | `0x0a` InsertMarginTable | 10 | `0x16` SetFundingClamps | 16 | `0x15` MigrateDexQuoteToken |
| 5 | `0x0b` SetFeeRecipient | 11 | `0x17` none (owner only) | 17.k | `k`, hip3Star sub-tag 0..=7 |
| 6 | `0x0d` SetMarginTableIds | 12 | `0x10` SetMarginModes | | |

AL bit 0 is set on every path that reaches step 3. The name and asset arms
(raw 0–5, 11, 14, 15, 17) load the constant 1. The group-stage arms (raw 6–10,
12, 13) load byte +0x28 of the stage result. Each of the five stages
(`0x2c66730`, `0x2c66a20`, `0x2c66d00`, `0x2c66fe0`, `0x2c672c0`) writes that byte as 1
immediately before its only `0x1a2` success store, so no selector skips the
disabled check.

## Findings beyond the landed code

- **Owner-only raw 11.** Raw 11 reaches the selector join `0x2c4834f` with CL
  `0x17`, so the membership lookup never runs. A HIP-3 deployer passes. Every other caller
  gets `0xf3`, and so does every caller of a Main row. The Rust model has no
  action for this tag.
- **`0xf3` vs `0xf4`.** Rust folds both into `UnauthorizedDeployer`. Within the
  23 Rust actions, only `0xf4` occurs.
- **Sub-deployer order.** The binary search `0x4552d70` compares action bytes
  by `(k < 8 ? 15 : k - 8, k)` (`0x4552da8..0x4552df6`), which places hip3Star
  tags 0..=7 after tags 8..=22. The B-tree search `0x35bf6c0` ranks its keys
  the same way (`0x35bf6cd..0x35bf6e4`, raw byte compare at `0x35bf750`).
  Sorting the emulated VecDeque by the raw byte instead (raw-byte order, the
  former derived `Ord`) changes 12 of 600 dispatcher records, so the #115
  container is kept in the first order. The Rust `Ord` already follows it.
  `0ef4c7c8e`, an ancestor of this packet's commit, replaced the derived `Ord`
  on `Hip3DeployAction` with `(is_hip3_star(), tag)`, which gives 8..=22 and
  then 0..=7. The test `permissions_use_outer_variant_order_before_star_subtags`
  in `src/dex-registry/tests/integration.rs` checks the `BTreeMap` keys and the
  `SubDeployers::encode_msgpack` bytes in that order.
  - Correction (2026-12-17, review of `1eaeeada2`): the first version of this
    paragraph said `SubDeployers` iterates in the derived order and would
    encode a mixed table differently from #115. It was written against base
    `637448244`, which did not contain `0ef4c7c8e`. With raw-byte order
    restored in `Ord`, the integration test above fails (left `[0..=22]`,
    right `[8..=22, 0..=7]`).

## Evidence

- **Vectors.** There are 25 selector cases (raw 0..=16, plus raw 17 with
  sub-tags 0..=7). Each runs with six rows (Main with byte +0x468 = 0 and 1;
  HIP-3 with 0..=3), four callers (deployer; `granted`, holding only the
  case's selector; `other`, holding every other action; `stranger`) and two
  container forms. That gives 1,200 records in 139,911 interpreter steps.
  - `flat`: a contiguous VecDeque with one-leaf address sets.
  - `wrap`: head 20 of capacity 32, with two-level address sets.
  - The two forms give identical results.
  - Addresses are 20 distinct bytes each, so a shifted compare cannot match.
- **Real code.** The following run from their own bytes:
  - the dispatcher `0x2c47660..0x2c4d2e9`;
  - the membership lookup `0x469e170` with its VecDeque binary search `0x4552d70`;
  - the status drop `0x44e0810`.
  - FDE extents and body SHA-256 are printed in [`validation.txt`](validation.txt).
- **Modelled callees.** Each hook checks the field it receives:
  - the row lookup by name, GOT `0x64e6a68` (String offsets +0x08/+0x18/+0x48/+0x78
    per arm, with the context at +0x7c0);
  - the five group stages (action +8);
  - the asset stage `0x2c66560` (action +8 / +0x20);
  - the raw 2 list converters `0x2d55b30` and `0x22b2a70`;
  - `malloc` at GOT `0x64df480` and `memcmp` at GOT `0x64dfb50`.
- **Tables.** Decoded from the ELF and kept in `oracle.tsv`: raw `0x60a7a8`,
  state `0x60a7f0` and selector `0x60a800`.

## Negative controls

- **Code bytes:** 12 of 12 single-byte patches change records (from 6 to 384
  of 600). They hit:
  - the AL gate, the disabled test and the `0x178` immediate;
  - the Main `setne`, the owner-only test and the membership key register;
  - the owner compare offset;
  - the migration Main test and the migration state-byte offset;
  - the RegisterAsset selector and the hip3Star `cmovs`;
  - the name-arm AL constant.
- **Stage flag:** with stage byte +0x28 = 0, 84 of 600 records change.
- **Order decoy:** the raw-byte VecDeque order (the former derived `Ord`)
  changes 12 of 600 records.
- **Digest:** `verify.py` refuses an input with another digest.
- **Rust:** the registry before `94a1b61b7` fails the replay; the landed registry passes.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-dex-disable-precedence/authorization-emulation/verify.py
sh research/work-items/RE-010-node115-dex-disable-precedence/authorization-emulation/replay.sh
```

`replay.sh` runs from the repository root, with the packet and
`src/dex-registry/tests/authorization_emulated.rs` tracked or staged. It runs
`cargo test --offline --locked` in two copied trees: `landed`, and
`pre-94a1b61b7` (registry hunks of `94a1b61b7` reverted). The output is
[`validation.txt`](validation.txt).

2026-12-17: the copied trees now take the oracle files from the
`include_str!` paths of `src/dex-registry/tests`. The fixed list lacked the
oracle of `oi_caps_apply_emulated.rs` (added in `c80739dec`), so the
whole-suite run no longer compiled. `validation.txt` was regenerated at
`ed99d26a7` with the relabelled decoy. The records, controls and both
`authorization_emulated` outcomes are unchanged; the whole suite now has 32
tests (20 before).

## Implementation and comparison

- There is no source change. `src/dex-registry/tests/authorization_emulated.rs`
  replays every record:
  - the selector byte maps to `Hip3DeployAction::ALL[cl]`;
  - the sub-deployer table is built as in the emulation;
  - status mapping: `0x178` → `DexDisabled(state)`, `0xf4` →
    `UnauthorizedDeployer`, `0x156` → `MainDexMigration`, and the two `0xf0`
    messages → `DexNotDisabled` / `DexAlreadyMigrated`.
- Result: 1,152 of 1,152 equal, and 48 owner-only records checked against the rule above.

## Results and limitations

- **Validated:** `ae77d8c58` and `94a1b61b7` as landed, for every selector of
  the dispatcher.
- **Not exercised:**
  - the B-tree map form (`0x35bf6c0`);
  - payload-stage rejections;
  - the post-authorization asset recheck from `0x2c485b2`;
  - RegisterAsset creation.
- **Next question:** the container order is settled (rank order in both
  searches, matched by the Rust `Ord`). Does the sub-deployer table decoder
  sort a MessagePack table whose actions arrive out of rank order, reject it,
  or keep it as sent (which would break both binary searches)?
