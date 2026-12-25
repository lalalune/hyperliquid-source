# RE-008: caller- and data-backed function inventory of staking in node #115

- Component: `staking` (issue #3928). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up staking, so that `total_function_windows` is a count from rules
  and not a guess?
- Claim status: the set is an observation under the rules below. The owners of A windows and of M rows are
  provisional (see "Limits").
- Method: the rules and code of
  [RE-012 node-runtime function inventory](../RE-012-node115-node-runtime-function-inventory/README.md), with
  `ME = "staking"`, plus one seed set M. Built at commit ae724c1d8c; the compared counts read
  `research/catalogue/byte-coverage.json` as committed in bd91611c6e.

## Rules

Functions are the 135,313 complete `.text` FDEs, decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a
RIP-relative address reference, or a function that references a `.data.rel.ro` vtable holding the function.

| Set | Rule |
| --- | --- |
| A | Registered window with component `staking` and no `dependency` tag. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are staking files. |
| B `own-location-majority` / `-upward` | As in the node-runtime packet (no rows here). |
| M `mapped-closure` | Not registered and not proved to belong elsewhere by `owners.tsv.gz`: a closure or code-region row (`in_closure` or `in_cgu_region`) of [RE-008 staking mapped inventory](../RE-008-node115-staking-mapped-inventory/README.md), unless its cited source is under `l1/src/action/` (the vote_global bodies) or `l1/src/exchange/`. |
| C | Not registered, no panic Location, and every caller (direct, address-taken, vtable or GOT slot) is in A, B, M or C (repeated until nothing is added). GOT-slot callers were added on 2026-12-19; no C or T row has one outside the counted sets, so no row changed. |
| P `api` | Not registered, not proved elsewhere, no first-party Location of another component, at least one caller (direct, address-taken, vtable or GOT slot) in a counted set, and at least 2 direct callees in counted sets. Checked once after the C closure; P rows do not seed C. |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open). |

M exists because only 5 functions carry a direct staking Location. The unmatched bodies that the issue lists
(lifecycle `0x3c3d480`, reward distribution `0x422abf0`, `TokenDelegate` `0x2c68bb0`) carry inlined
Locations of other crates and would otherwise not be counted at all.

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 733 | 1,120,180 | 733 (372 raw-equal), 1,120,180 B |
| B own-location | 0 | 0 | 0 |
| M mapped-closure | 1 | 8,082 | 0 |
| C private callee | 0 | 0 | 0 |
| P api | 0 | 0 | 0 |
| **Counted** | **734** | **1,128,262** | **733** |
| library, only staking callers | 0 | 0 | not counted |
| open | 0 | 0 | not counted |

`total_function_windows` for staking is 734: 372 raw-equal, 361 equal only outside relocation
fields, 0 differing and 1 not compared. Rerun of 2026-12-25 on main `10aff042f7` after a catalogue run (#3929):
the previous count was 731. New counted rows: `0x241d410`, `0x36c8a10`, `0x4159450`. No counted row left.
Registered since the last run, already counted or listed before: `0x3c3c260`, `0x4159450`, `0x4224b30`, `0x422abf0`.
The rows that `verify.py` used for its controls are registered now. Registered rows that satisfy the same rule stand in for them,
and a new control checks that the relabelled table passes before it is perturbed.

The earlier runs, newest first. The previous count was 731 (257 raw-equal, 460 equal only outside relocations). Rerun of 2026-12-25 on main 0b5f178f3a: 27 A
rows join, and the C row `0x3689390` leaves because it is registered as bridge now. Four of the 27 were counted before (two C, two M), two
were open and one was a library row; the other 20 are new, among them ten decoders of the unit enum `accelerated/constitutional/ecosystem/electoral`. With no C row left, `verify.py` tests its C controls on
an A row that the B seed calls and that satisfies the C rule. `owner_review.py` was not rerun, so the new rows have no owner review yet.

Earlier: `total_function_windows` for staking was 709. Rerun of 2026-12-24 on main 89b2ef0d75 (`inventory.py --write`,
`owner_review.py`, `verify.py`, log at the end of `offline.log`): 9 rows added, 1 removed, 1 moved set. Joined A because
they are now registered as staking: the retire_signer body `0x3c36ba0` (was M; its shard was listed in the registry by
08d93da2be), the snapshot step `0x36cab90`, the four `StakingLink` serializers `0x46a0530`, `0x46a0900`, `0x5364340`,
`0x53645b0`, the delegation-row value writer `0x5b06d30` (fields t and w; the harness calls the type `json_state::risk::Since`)
and three `ValidatorL1VoteTracker` serializers `0x275d1c0`, `0x3691250`, `0x518c690`. Left: the serde_json library row
`0x50830b0`. Compared counts come from the catalogue of that main commit, which lags the registry: 9 A rows are not yet
compared there. Owner review: 135 rows, 130 keep, 5 open. New open rows: the three `ValidatorL1VoteTracker` serializers
(owners table `component:abci`, registered-claim; the ids still say abci). They stay counted because they are registered
as staking: the abci lead moved them from abci to staking by type in ad58f70776 (#3923), after the owners table was built. Raw-equal stays 252; normalized-only grows from 431 to 439. M now has 4 rows.

Earlier: `total_function_windows` for staking was 700. Rerun of 2026-12-23 on main 7d0fbefb80 (`inventory.py --write`,
`owner_review.py`, log in `offline.log`): 17 rows added, 16 removed (some are the same start moving set). Joined A because others registered them as staking:
the two T derive-twins `0x3ef45b0` and `0x48045b0` (now registered CStaking visitor callees; set T is empty, so verify.py reports its wrong-twin control as not applicable), the EpochValues
serializers `0x274c9c0` and `0x274cc00` (moved from consensus by 6c70d752dd), the former C row `0x4351520`, three 361-B
`0x1837850`/`0x2fbd7e0`/`0x480fc60` and the serde instances `0x4222950`, `0x5363ff0`, `0x25d9d70`,
`0x46a0bf0`, `0x3352840`, `0x5278fd0`, `0x5293d60`, `0x4050b60`, plus the former library row `0x2236e50`. The library row `0x4146330` left the inventory: not investigated in this rerun. Left A because their
windows were withdrawn from the registry (no node115 window holds the extent now): the copies `0x4d54d50` and
`0x4d55220` (346 B each; their only callers `0x58c2529`/`0x58c26d9` are the book-user converters of
RE-010-i3924-book-user-state-from, not staking), `0x275c4f0`, `0x275c7a0`, `0x3690580` and `0x5637af0`; and the C
rows whose callers were those copies (`0x5b7ece0`, `0x5b931c0`, `0x3db33f0`, `0x3dbedf0`, `0x3dda220`). Owner review:
124 rows, 122 keep, 2 open. Open, still counted because they are registered as staking: `0x274cc00` (its only
caller `0x2754910` is the foundation `EpochValuesRing` serializer, while its twin `0x274c9c0` is reached from the
staking `EpochTracker<CValidatorStakes>` writer `0x2753f90`) and `0x4050b60` (`ActionTracker` JSON reader; callers
`0x3f49d00`, `0x3f64390` are serde_json access glue under the foundation `ValidatorL1VoteAction` row readers
`0x3727290`, `0x37716b0`). Neither caller graph proves a staking owner; both are listed as open, not moved.
Raw-equal stays 252; normalized-only grows from 422 to 431.

Earlier: `total_function_windows` for staking was 697. Rerun of 2026-12-23 on main df9ae0852a plus a local `make catalogue`:
82 A rows left the inventory because b7c336cb98 (action-wire lead, #3912) moved 172 action payload field visitors,
among them the staking action payload visitors (`GovVoteAction`, `CDeposit` and others in `fp-staking.json`), to
action-wire. That owner fix is accepted here: they are serde impls of action types, not staking state. All 82 were
raw-equal, so raw-equal falls from 334 to 252. Eleven windows newly registered as staking by others joined A
(`0x2754580`, `0x36908d0`, `0x36c6ba0`, `0x36c7110`, `0x36c74d0`, `0x3be6b90`, `0x422e0f0`, `0x4d97d30`,
`0x4d98410`, `0x5612de0`, plus `0x3be68f0`, formerly a library row), and five counted rows moved into A when they were
registered (`0x3c374e0` and `0x3c3ae00` from M; `0x3d5dfb0`, `0x3d6e9d0` and `0x3daca10` from C). New rows outside A:
`0x4351520` (C, counted; its note names caller `0x422e0f0`) and `0x2236e50` (rmp-serde, library, not counted). Owner review: 115 rows. The one row the
first pass left open: `0x422e0f0` `has_bridge_quorum` is registered as staking but the owners table names bridge (registered claim);
its only caller is the staking `has_quorum` 0x36c7f70, so a new owner_review.py rule (every caller is a registered
staking window) keeps it: 115 rows, all keep. None of the 16 new A rows is raw-equal in the
catalogue (15 compared). Earlier, 767. Rerun of 2026-12-22 on main 30cf03250a: five windows registered as staking by
staking-p01 joined A (`0x3be64e0`, `0x3be66e0` epoch_values MessagePack writers; `0x5aeafe0`, `0x5aeb300` epoch_values
pretty JSON serializers, the first previously a library row; `0x5363c20` user_to_staking_link2 pretty JSON field). Two
library map writers they call (`0x4159450` rmp-serde, `0x50830b0` serde_json) joined the uncounted library rows. Owner
review: 103 rows, all keep, none open. Earlier, 762. Second rerun of 2026-12-19: `0x3d1ea50` (29 B, registered as staking
by others as `node115-i3923-staking-user-state-default-3d1ea50`) joined A, and the new set P admits one function,
`0x4224b30` (3,480 B). The decoder caller graph misses it because every caller reaches it through a GOT slot
(`call [rip+disp32]`, slot filled by an R_X86_64_RELATIVE relocation). Its GOT callers are the jailing body
`0x3c3c260` (B), `0x3c3b2b0` (M), `0x4224130` and `0x422c320` (A), plus `0x3691520`, `0x4dff980` and `0x5b2aa70`
(not staking). Its counted direct callees are `0x3d70a50` (active owner minimum stake projection), `0x3bcc5b0` and
`0x3bcb9a0` (staking L1Map builders); the rest are foundation L1Map/B-tree helpers, a sort helper and `Once`. Its
only Locations are `library/alloc/src/collections/btree/navigate.rs` and `library/std/src/sync/once.rs`. It lies in
the staking run between `0x4224130` and `0x422abf0`. Inference, not proof: a staking query used by node-runtime as well.
The rule admits no other function. Earlier rerun of 2026-12-19 (760): the PendingWithdrawals readers `0x1b9b820` and `0x4936050`
moved from foundation to staking (RE-008-i3928-staking-type-owner-chains-115) and joined A; the third CStaking
visitors `0x48045b0` (MessagePack, twin of `0x182ac30`, 31 of 31 tokens) and `0x3ef45b0` (JSON, twin of `0x1d793e0`,
27 of 27 tokens) left "library" for the new set T; `0x276cc30` and `0x51a82f0` (ValidatorState serializers, registered
as staking by others) joined A; `TokenDelegate` `0x2c68bb0` was registered as staking and moved from M to A; the C rows `0x3009d40` and `0x3d904b0` were registered as staking with a `rust-core`
dependency tag and `0x3ccfa20` under foundation, so they left C; the `Vec::dedup_by` bodies `0x3d9a220` and `0x5b2c380`
were registered as staking with a `rust-alloc` dependency tag (e513b96f88) and left C too. The compared column reads the committed catalogue, which
still shows the two moved readers under foundation until the central job regenerates it. Earlier: 759 (757 at first registration; the two pretty JSON serializers `0x5b07530` and `0x5b07650`, registered as staking in 645fefd82b, joined set A on the rerun of 2026-12-18). The B row is the jailing body `0x3c3c260` (`jailing.rs`). The
M rows are `0x2c68bb0`, `0x3c36ba0`, `0x3c374e0`, `0x3c37ae0`, `0x3c3ae00`, `0x3c3b2b0`, `0x3c3d480` and
`0x422abf0`. 4 A windows (68,883 B) are registered extents without a compared body: the CStaking map visitors
`0x182ac30`, `0x2fb0a00` and `0x1d793e0`, and the vote-lock extension `0x4221ca0`.

## Checks

[verify.py](verify.py) checks the table against the binary only: every row is a complete FDE, every B row fits
its Location rule, every M row is a closure or code-region row of the mapped inventory, every C row has no
Location and only counted callers, and the totals equal `summary.json`. Negative controls: removing one B
seed breaks the caller rule of some C row, and moving one C start by 4 bytes is rejected. Both hold.

[checks.py](checks.py) compares with the mapped inventory and the owners table:

- Of the 45 closure functions of the mapped inventory, 33 are counted: 29 A, 1 B and 3 M. The other 12 are
  registered under exchange or action-wire (`stake_requirement.rs`, `impl_user.rs`, `category_count`,
  `admission_other_chain`), or are the three vote_global bodies (`l1/src/action/vote_global.rs`, #3912).
  All 39 code-region functions are counted: 32 A, 1 B and 6 M.
- 90 A windows (160,604 B) have an owners-table owner other than staking: 59 serde_json, rmp_serde or
  serde_core leads, probably generic instantiations over staking types that may need a `dependency` tag;
  18 other-component leads; 1 unknown; and 12 sysroot or foundation owners, 9 of them proved (5 core,
  2 alloc, 2 foundation). If all 90 moved out, the count would be 667.

All commands and outputs are in [offline.log](offline.log).

## Owner review of set A rows with a non-staking owners-table owner

`owner_review.py` writes `owner-review.tsv`. It covers the 96 set A rows (178,081 B) of the 2026-12-19 rerun (92 rows, 161,149 B before)
whose RE-001 owners-table owner is not `component:staking`. For each row it follows copy
and twin links to the window whose compiled body is reused, and reads the compiled symbol
from the evidence record of that window. Output (see `offline.log`):

| decision | rows | basis |
|---|---:|---|
| keep | 45 | the compiled symbol is a derive-generated `impl Serialize` or a `Deserialize` visitor of a first-party type (CStaking, EpochState, ValidatorState, UserDelegation, Proposal, NodeIp, RetiredSigner, Delegations, EpochVote replies, StakingLink) |
| keep | 25 | first-party function rebuild per its label; the owners-table owner is a lead from inlined library Locations or from callers |
| keep | 8 | copy registered under the owner of its own callers (the copy rule) |
| keep | 7 | drop glue of a first-party type (CStaking, L1Map into-iter, L1Set) |
| keep | 11 | caller graph closes at staking own-type roots (CStaking, ValidatorL1VoteTracker, CValidatorProfile readers), checked in RE-008-i3928-staking-type-owner-chains-115: 6 PendingWithdrawals readers (owners table: bridge), 4 ActionTracker readers (action-wire), the 17 B Decibps forwarder copy (serialization). These were the 9 open rows of the first review plus the two moved readers. |

Observation: on these rows the `crate:serde_json`, `crate:rmp_serde`, `crate:serde_core`
and `sysroot:*` owners-table leads come from library Locations inlined into first-party
derive code, or from caller rules. None of the compiled symbols is an upstream crate
function. Inference: under the dependency-tag rule none of these rows needs a `dependency`
tag, so this review changes no registry entry. No row is open after the caller graphs of
RE-008-i3928-staking-type-owner-chains-115.

## Limits

- Not searched: staking code inlined completely into another component function, and staking functions
  without a Location that are called from outside the set (shared helpers). Both would raise the count.
- Not counted because no rule admits them: `0x36c8a10` (register_validator handler, owners table: unknown),
  `0x36c93c0` and `0x4224b30`, which the issue lists as staking work, and the `TokenDelegate` copy
  `0x55f3d50`. Each would raise the count by one once its owner is settled.
- M follows the mapped inventory, which is earlier evidence. The owners table gives six M rows leads to
  another owner: foundation or assets through inlined Locations (`0x3c36ba0`, `0x3c37ae0`, `0x3c3d480`,
  `0x422abf0`), sysroot std (`0x3c374e0`) and action-dispatch by callers (`0x2c68bb0`). Their owner is open.
- A, and therefore the total, follows the registry at the commit above. Rerun `inventory.py --write` after
  owner moves.
