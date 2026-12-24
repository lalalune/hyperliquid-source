# node115-dex-registry-user-switch

Clean-room Rust source for node #115 `0x448cd50` (822 bytes), the HIP-3 DEX user switch called from three
dex-registry handlers. Evidence and comparison: `research/work-items/RE-007-i3916-dex-user-switch`.

`base/src/l1_map.rs` is `src/node115-base/src/l1_map.rs` plus `contains_key`. Build with
`cargo +1.95.0 build --release --offline --locked`. MIT licence.
