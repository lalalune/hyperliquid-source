# Node #115 spot balance guards

Independently authored Rust for two `SpotClearinghouse` balance guards of
Linux x86-64 `hl-node` #115
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

| Function | Node #115 FDE | Meaning |
|---|---|---|
| `spot_hold_fits_total` | `0x3bf4fa0..0x3bf511a` | `hold + wei <= total`, false on `u64` overflow |
| `spot_available_covering` | `0x3bf4950..0x3bf4af8` | `total - hold` if it is at least `wei`, else error byte `0x14` |

All amounts are `u64` token wei. A missing user or token reads as a zero
balance. `total - hold` underflow calls a caller-located reporter and
continues with zero.

`main.rs` is the reconstruction. `opaque/lib.rs` is only a call boundary and
reconstructs nothing. `user_state_lookup` in `main.rs` is likewise a
placeholder for node #115 `0x4716cc0`. Field names, the error enum name and
the function names are inferred; offsets and constants are observed.

The byte comparison, its limits and the exact build recipe are in
[`research/work-items/RE-007-node115-risk-spot-balance-guards`](../../research/work-items/RE-007-node115-risk-spot-balance-guards/README.md).
`cargo build --release --offline` also builds the crate, but the comparison
uses the direct `rustc` recipe recorded there.
