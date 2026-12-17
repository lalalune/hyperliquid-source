use node115_alt_trading_action_serialize::payloads::*;
use node115_alt_trading_action_serialize::types::{Chain, U256};
use serde::Serialize;
mod arms {
    use super::*;
    use node115_alt_trading_action_serialize::types::{
        AddressEncoding, ChainId, EvmBytes, Units, Unvalidated,
    };
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Companion {
        pub gas_limit: Units,
        pub destination_chain_id: ChainId,
        pub max_cost: Units,
        pub source_chain_id: ChainId,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SendToEvmWithDataAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub token: Text,
        pub amount: Text,
        pub source_dex: Text,
        pub destination_recipient: Text,
        pub address_encoding: AddressEncoding,
        pub destination_chain_id: ChainId,
        pub gas_limit: Units,
        pub data: Unvalidated<EvmBytes>,
        pub nonce: Nonce,
    }

    use node115_alt_trading_action_serialize::types::{Nonce, Text};
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SpotSendAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: Text,
        pub token: Text,
        pub amount: Text,
        pub time: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SendAssetAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: Text,
        pub source_dex: Text,
        pub destination_dex: Text,
        pub token: Text,
        pub amount: Text,
        pub from_sub_account: Text,
        pub nonce: Nonce,
    }
}
use arms::{SendAssetAction, SendToEvmWithDataAction, SpotSendAction};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    SpotSend(SpotSendAction),
    Companion(arms::Companion),
    SendAsset(SendAssetAction),
    SendToEvmWithData(SendToEvmWithDataAction),
    CDeposit(CDepositAction),
    CWithdraw(CWithdrawAction),
    CUserModify(CUserModifyAction),
    TokenDelegate(TokenDelegateAction),
    UsdSend(UsdSendAction),
    UsdClassTransfer(UsdClassTransferAction),
}
fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
