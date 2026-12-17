# node115-risk-deficit-consume

Independently authored Rust (MIT) for packet
[`RE-007-node115-risk-deficit-consume`](../../research/work-items/RE-007-node115-risk-deficit-consume/README.md):
the deficit-collection pipeline of `src/node115-risk-deficit-collect` plus module `extra` (two more callers of
`margin_deficits`, a device that keeps it out of line). rustc emits rayon's
`FlatMapIterFolder<ListVecFolder<Deficit>, F>::consume` (node #115 `0x442db80`). `main` never runs the pipeline.
