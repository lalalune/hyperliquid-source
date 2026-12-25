//! Byte strings with the serializer of the published impl-serde macro, and the address type; a crate below the votes.
#[derive(Clone, Copy, PartialEq)]
pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq)]
pub struct H256(pub [u8; 32]);
impl_serde::impl_fixed_hash_serde!(H160, 20);
impl_serde::impl_fixed_hash_serde!(H256, 32);
#[derive(Clone, Copy, PartialEq, serde::Serialize)]
pub struct Address(pub H160);
