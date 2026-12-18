//! Transfers from the L1 to the EVM.
use alloy_primitives::{Address, Bytes, B256, U256};
use serde::Serialize;
#[derive(Serialize)] pub struct L1ToEvmNativeTokenTransfer { pub wei: U256, pub user: Address }
#[derive(Serialize)] pub struct DestinationChainId(pub u32);
#[derive(Serialize)] pub struct Nonce(pub u64);
#[derive(Serialize)] pub struct SendToEvmData { pub destination_recipient: B256, pub destination_chain_id: DestinationChainId, pub gas_limit: u64, pub nonce: Nonce, pub data: Bytes }
#[derive(Serialize)] pub struct L1ToEvmErc20Transfer { pub token: u64, pub system_address: Address, pub contract: Address, pub wei: U256, pub user: Address, pub send_to_evm_data: Option<SendToEvmData> }
