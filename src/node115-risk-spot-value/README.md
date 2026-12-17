# Node #115 spot balance value fold (partial)

Independently authored Rust (MIT) for the SpotClearinghouse spot balance
value fold of Linux x86-64 hl-node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
FDE 0x3bf4cb0..0x3bf4f9f (751 B). Not byte-identical; see
research/work-items/RE-007-node115-risk-spot-value-fold.

src/main.rs is the reconstruction. ext/src/lib.rs only provides the
cross-crate call boundaries (token_px for 0x3bf61d0, token_value for
0x434f790, report for 0x4524e40) and reconstructs nothing. other_get and
other_sum_* only exist so IndexMap::get and the BTreeMap iterator keep
more than one caller; they reconstruct nothing.
