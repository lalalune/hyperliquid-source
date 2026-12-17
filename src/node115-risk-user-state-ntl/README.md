# Node #115 user-state net notional reader

Independently authored Rust for one `UserState` method of Linux x86-64
`hl-node` #115
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

`user_state_net_ntl` (`0x3beb700..0x3beb972`,
`l1/src/clearinghouse/user_state.rs:89`) returns a signed notional: for the
whole account when no asset is given, or for one position (0 if the user has
none in that asset). In both cases it is a summary notional minus an unsigned
debit, with a checked conversion and an overflow report.

The summary routines in `opaque/` are placeholders. Names are inferred;
offsets are observed. The decimal scale of `Ntl` is not established.

Comparison, build recipe and limits:
[`research/work-items/RE-007-node115-risk-user-state-ntl`](../../research/work-items/RE-007-node115-risk-user-state-ntl/README.md).
