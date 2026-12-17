# node115-risk-margin-table

Independently authored Rust (MIT) that rebuilds two node #115 functions used
by the margin-table range of `l1/src/clearinghouse/margin_table.rs`:
`VecDeque::partition_point` over 40-byte `(u64, row)` entries with the
predicates `k <= key` (`0x4550ee0`, 228 B) and `k < key` (`0x45510d0`, 226 B).
Both compare raw-equal. Evidence, build settings and limits:
[`research/work-items/RE-007-node115-risk-margin-table`](../../research/work-items/RE-007-node115-risk-margin-table/).

`SmallMap`, `Range`, `MarginTable`, `Tier` and `compare` are context with
placeholder names. Their bytes are not claimed.

```sh
cargo +1.95.0 build --release --locked
```
