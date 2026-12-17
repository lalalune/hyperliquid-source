# node115-risk-spot-hold-reserve

Independently authored Rust for the node #115 `SpotClearinghouse` hold
reservation at `0x3bf4b00..0x3bf4c25` (Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

`spot_try_add_hold` rebuilds to the complete 293-byte FDE with 270 raw-equal
bytes and 28 bytes in 7 relocation fields, no other differences. Evidence,
build recipe and limits: `research/work-items/RE-007-node115-risk-spot-hold-reserve/`.

This crate is a comparison unit, not a working clearinghouse. `balance_entry`,
`or_default` and `discard` are placeholders that only fix the call shape, and
`user_state` exists only to give the `IndexMap` hash/find instantiations a
second user, as `0x4716cc0` does in #115. Dependencies: `indexmap 2.7.1`
(locks `hashbrown 0.15.2`). MIT.
