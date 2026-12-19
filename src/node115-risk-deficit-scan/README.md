# node115-risk-deficit-scan

Independently authored Rust (MIT) for RE-007 packet
[RE-007-node115-risk-deficit-scan](../../research/work-items/RE-007-node115-risk-deficit-scan/README.md).
The upstream `state` crate includes the clearinghouse margin modules and the
`UserState::margin_deficits` model of `src/node115-risk-available-margin` by path, adds a 0x78-byte
`Account` stand-in (am::UserState plus 0x28 bytes of padding) and instantiates the Vec growth path
for `(User, Vec<Deficit>)` rows. The recon crate drives a local `deficits` stand-in through rayon
`IndexMap::par_iter().filter_map(..).collect()` over every account, so that rustc emits rayon
`IterProducer<Bucket<User, Account>>::fold_with` (node 115 0x3914420) and its
`bridge_producer_consumer::helper` (0x3ebf2d0). The recon crate is built with 13 codegen units and every
dependency with 256; at 12, 14 or 256 recon units the windows differ (offline.log). `main` never runs
the pipeline (`black_box(None)`); the binary exists only to be compiled and compared.
