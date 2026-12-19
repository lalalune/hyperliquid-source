# node115-risk-rank-scan

Independently authored Rust (MIT) for RE-007 packet
[RE-007-node115-risk-rank-scan](../../research/work-items/RE-007-node115-risk-rank-scan/README.md).
It includes the position-rank harness sources by path and drives rank through rayon
IndexMap::par_iter().filter_map(..).collect() over every account, so that rustc emits rayon
IterProducer<Bucket<User, Account>>::fold_with (node 115 0x3914de0) and its
bridge_producer_consumer::helper (0x3ebe180). The recon crate is built with 14 codegen units and every
dependency with 256; at 12, 13 or 256 recon units the helper differs. The rows crate is the upstream
instance of the Vec growth path. main never runs the pipeline (black_box(None)); the binary exists only
to be compiled and compared.
