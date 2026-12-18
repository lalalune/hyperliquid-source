//! Model the owned EVM data after wire decoding. The decoder input is a control.
use node115_alt_trading_action_deserialize::{payloads::SendToEvmWithDataAction, types::*};
use std::mem::{offset_of, size_of};
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct OwnedSendToEvmWithData {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub token: Text,
    pub amount: Text,
    pub source_dex: Text,
    pub destination_recipient: Text,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: ChainId,
    pub gas_limit: Units,
    pub data: bytes::Bytes,
    pub nonce: Nonce,
}

const _: () = {
    assert!(size_of::<bytes::Bytes>() == 32);
    assert!(offset_of!(OwnedSendToEvmWithData, data) == 0x60);
    assert!(offset_of!(OwnedSendToEvmWithData, address_encoding) == 0xb4);
};

fn retain<T>() {
    std::hint::black_box(drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<OwnedSendToEvmWithData>();
    retain::<SendToEvmWithDataAction>();
}
