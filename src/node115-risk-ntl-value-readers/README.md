# Node #115 clearinghouse notional value readers

Independently authored Rust for three per-user notional readers of Linux
x86-64 `hl-node` #115
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

| Function | Node #115 FDE | Meaning |
|---|---|---|
| `user_net_ntl` | `0x4479470..0x4479585` | summary notional minus debit |
| `user_free_ntl` | `0x446bdd0..0x446bf59` | mode-4 net, floored at 0, minus entry amount |
| `user_net_less_reserve` | `0x447c3b0..0x447c612` | net minus 1.01 x entry amount (mode 4), plus a state flag |

Values are the signed 64-bit `Ntl` quantity of `l1/src/qtys/impl_ntl.rs`; its
decimal scale is not established. Callees in `opaque/` and the two lookups
are placeholders. Names are inferred; offsets and constants are observed.

Comparison, build recipe and limits:
[`research/work-items/RE-007-node115-risk-ntl-value-readers`](../../research/work-items/RE-007-node115-risk-ntl-value-readers/README.md).
