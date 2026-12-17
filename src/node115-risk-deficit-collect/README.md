# node115-risk-deficit-collect

Independently authored Rust (MIT) for RE-007 packet
[`RE-007-node115-risk-deficit-collect`](../../research/work-items/RE-007-node115-risk-deficit-collect/README.md).
It includes the existing `margin_deficits` sources by path and drives them through rayon
`par_iter().filter_map(..).flat_map_iter(..).collect::<Vec<_>>()`, so that rustc emits rayon's
`ListVecFolder<Deficit>::consume_iter` (node #115 `0x35c3200`). `main` never runs the pipeline
(`black_box(None)`); the binary exists only to be compiled and compared.
