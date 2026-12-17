# Node #115 spot hold release

Independently authored Rust for the `SpotClearinghouse` hold release of
Linux x86-64 `hl-node` #115
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`),
FDE `0x3c0daf0..0x3c0dc2d` (317 B).

`spot_hold_release(user, spot, is_buy, sz, px)` asks a helper in another
crate for `(token, Option<wei>)` of the spot pair side opposite to
`is_buy`, returns when the amount is `None`, then takes the user state
with `IndexMap::entry(user).or_default()`, the token balance with the
per-user balance map entry and `or_default`, calls a bookkeeping method on
the field at `self + 0x590`, and lowers `hold` by `wei`. On underflow it
calls a caller-located reporter and stores zero.

`src/main.rs` is the reconstruction. `ext/src/lib.rs` only provides the
two cross-crate call boundaries (`spot_token_wei`, `report`) and
reconstructs nothing. `balance_entry`, `BalanceEntry::or_default` and
`Tracker::touch` are placeholders for node #115 `0x3ccabb0`, `0x3f16820`
and `0x3c003c0`; the `other_*` functions only reproduce the inlining
context of the shared IndexMap helpers. Names and types are inferred; offsets,
call targets and constants are observed.

Comparison, limits and recipe:
[`research/work-items/RE-007-node115-risk-spot-hold-release`](../../research/work-items/RE-007-node115-risk-spot-hold-release/README.md).
