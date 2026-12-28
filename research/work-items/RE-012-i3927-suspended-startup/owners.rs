// SPDX-License-Identifier: MIT
pub struct D(pub Vec<u64>);
pub struct E(pub Vec<u128>);
pub fn release_de(d: std::sync::Arc<D>, e: std::sync::Arc<E>) {
    drop((d, e));
}
