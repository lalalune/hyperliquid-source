# `action-dispatch` — Integrated Node #115 Action Router & Handlers

Target binary: Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Integrates all seven `action-dispatch` handler micro-crates with `action-wire`
and the independently authored Rust reconstruction of node #115's central
92-arm action router `0x2bda7c0` (`research/work-items/action-dispatch-router-115`):

- `router`: complete 92-arm dispatch table (`0x609f00`), tag-to-index niche
  mapping (`< 0x86 => VoteGlobal (20)`), trading-action feature-flag 50 gate
  bitmask `0x501d` (`noop`, `batchModify`, `cancel`, `cancelByCloid`, `modify`,
  `order`), latency timer sentinel `0x3b9aca00` (`1_000_000_000`), and exact
  argument shapes (`None`, `TagPointer`, `TagPointerPlus8`, `PayloadLoads`)
- Re-exported handler micro-crates:
  - `node115-action-admission-binding`
  - `node115-display-name-decision` & `node115-display-name-state`
  - `node115-builder-approval` (`0x3c1a510`)
  - `node115-claim-rewards`
  - `node115-referral-code` (`0x285c730`, `0x3c193d0`)
  - `node115-set-referrer` (`0x3c17590`)

## Using the reconstructed handlers

`dispatch::{central,direct,timed}` route typed actions. For a detached decoded
record, `selection::Admission::handle` selects the effective key, checks prior
restrictions and market admission, and runs the recovered handler branches.
The original account remains the caller. A forwarded result passes the
remaining operation to the supplied continuation. An accepted priority
bid updates the slot, spot balance and collected fees locally.

- [Agent approval](../../research/work-items/RE-010-node115-agent-approval/README.md)
  updates the named or unnamed agent record in arm 1. For arm 9 supply
  `AccountState::epochs` and the validator records in `ActionView::rows`.
  After [epoch publication](../../research/work-items/RE-010-node115-force-epoch/README.md),
  the continuation receives `HandlerArgs::EpochPublished`. Its result is ignored.
- [CallerState](../../research/work-items/RE-010-node115-router-callers/README.md)
  models stream and wrapped calls, including expiry accounting, dispatch
  counters and reply conversion.
- Pass a forwarded USD class transfer (51 or 59) to `Admission::resume_account`
  with `account_preparation::Ledgers` to settle on DEX 0. Supply the selected
  vault row when applicable. [Ledger evidence](../../research/work-items/RE-010-node115-dispatch-balances/README.md)
  covers permissions, account and spot balances, counters and failure paths.
- `Admission::with_order_account` wraps a market operation with preparation
  and restoration. The callback returns the market result and the live
  post-operation enable flag.
- For [borrow/lend](../../research/work-items/RE-010-node115-borrow-lend-dispatch/README.md)
  (56 or 74), `Admission::resume_bole` checks both rate windows and the
  selected operation. The caller supplies position calculation and application.

The [RE-010 integration packet](../../research/work-items/RE-010-node115-dispatch-integration/README.md)
separates entry-point coverage from byte comparisons. The 92 route entries
do not establish complete downstream exchange behavior or binary identity.

## Test

```sh
CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=4 \
  CARGO_TARGET_DIR=work/target/risk-exchange \
  cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
```
