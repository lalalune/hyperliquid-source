# node115-risk-rank-collect

Independently authored Rust (MIT) for RE-007 packet
[RE-007-node115-risk-rank-collect](../../research/work-items/RE-007-node115-risk-rank-collect/README.md).
It includes the position-rank harness sources by path and drives rank through rayon
into_par_iter().filter_map(..).collect() over an IndexMap of accounts, so that rustc emits rayon
FilterMapFolder<ListVecFolder<(f64, User)>, F>::consume_iter (node 115 0x3913ec0). The rows crate is the
upstream instance of the Vec growth path. main never runs the pipeline (black_box(None)); the binary exists
only to be compiled and compared.
