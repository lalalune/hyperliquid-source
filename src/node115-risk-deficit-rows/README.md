# node115-risk-deficit-rows

Independently authored Rust (MIT) for RE-007 packet
[RE-007-node115-risk-deficit-rows](../../research/work-items/RE-007-node115-risk-deficit-rows/README.md).
The `rows` library crate holds the node's small/large ordered map (`L1Map`: a ring of at most 64
rows or a `BTreeMap`) with its parallel collector, and the all-accounts deficit scan that collects
`(user, deficits)` rows into it. It reuses the `state` crate of `src/node115-risk-deficit-scan`
unchanged by path. Built with 8 codegen units for `rows` (13 for the recon binary, 256 for every
dependency), rustc emits the collector (node 115 0x3c6df60), rayon `par_extend` (0x3d9bdf0),
`Vec::dedup_by` (0x3d9b560) and the `VecDeque` drop glue (0x3cf8840) as separate functions.
`main` never runs the pipeline (`black_box(None)`); the binary exists only to be compiled and
compared. `cargo +1.95.0 test --offline --locked -p rows` runs the behaviour tests.
