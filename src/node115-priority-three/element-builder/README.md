# Node #115 borrow-lend reserve configuration

Safe `no_std` Rust for two functions of Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`:

- `upsert_reserve` (`0x36a1330`) creates or patches the reserve of one token.
- `Reserve::violations` (`0x369f950`) is the check it applies first.

`ReservePatch::caps_in_range` is the separate cap limit tested by the three global-vote
handlers that call it.

The crate began as a projection of the one 0xb0-byte element built at `0x36a19f2`.
That version left the LTV, price, price bounds, caps and clock as zero; the target
writes them all. The package name is unchanged.

Evidence: [RE-010-node115-bole-reserve-upsert](../../../research/work-items/RE-010-node115-bole-reserve-upsert/README.md).
`tests/*.tsv` are generated from the target by that packet's `verify.py`.
