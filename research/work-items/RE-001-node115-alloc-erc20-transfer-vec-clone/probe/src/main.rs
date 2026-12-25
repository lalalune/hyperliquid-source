#![allow(dead_code)]
// Field-faithful stand-ins for the hl-node 115 L1ToEvmErc20Transfer family (field names and kinds as in the
// reconstructed spot_evm.rs harness types; derive(Clone) added). See README.
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod evm {
#[derive(Clone, Copy)] pub struct AlloyFixedBytes<const N: usize>(pub [u8; N]);
pub type AlloyAddress = AlloyFixedBytes<20>;
pub type AlloyB256 = AlloyFixedBytes<32>;
#[derive(Clone, Copy)] pub struct AlloyU256(pub [u64; 4]);
#[derive(Clone)] pub struct AlloyBytes(pub bytes::Bytes);
#[derive(Clone, Copy)] pub struct Token(pub usize);
#[derive(Clone, Copy)] pub struct Nonce(pub u64);
#[derive(Clone, Copy)] pub struct DestinationChainId(pub u32);
#[derive(Clone)]
pub struct SendToEvmData {
    pub destination_recipient: AlloyB256,
    pub destination_chain_id: DestinationChainId,
    pub gas_limit: u64,
    pub nonce: Nonce,
    pub data: AlloyBytes,
}
#[derive(Clone)]
pub struct L1ToEvmErc20Transfer {
    pub token: Token,
    pub system_address: AlloyAddress,
    pub contract: AlloyAddress,
    pub wei: AlloyU256,
    pub user: AlloyAddress,
    pub send_to_evm_data: Option<SendToEvmData>,
}
}
pub mod user {
use super::evm::L1ToEvmErc20Transfer;
#[inline(never)] pub fn v1(x: &Vec<L1ToEvmErc20Transfer>) -> Vec<L1ToEvmErc20Transfer> { x.clone() }
#[inline(never)] pub fn v2(x: &Vec<L1ToEvmErc20Transfer>) -> Vec<L1ToEvmErc20Transfer> { x.clone() }
}
use evm::L1ToEvmErc20Transfer as T;
fn main() {
    black_box(user::v1 as fn(&Vec<T>) -> Vec<T>);
    black_box(user::v2 as fn(&Vec<T>) -> Vec<T>);
    println!("{}", std::mem::size_of::<T>());
}
