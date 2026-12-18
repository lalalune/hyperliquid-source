use node115_alt_trading_action_serialize::payloads::*;
use node115_alt_trading_action_serialize::types::{Chain, U256};
use serde::Serialize;
mod arms {
    #[derive(Serialize)]
    pub struct Wei(pub u64);
    use super::*;
    pub enum Network {
        Local,
        Sandbox,
        Testnet,
        Mainnet,
    }
    impl Serialize for Network {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Local => s.serialize_unit_variant("Chain", 0, "Local"),
                Self::Sandbox => s.serialize_unit_variant("Chain", 1, "Sandbox"),
                Self::Testnet => s.serialize_unit_variant("Chain", 2, "Testnet"),
                Self::Mainnet => s.serialize_unit_variant("Chain", 3, "Mainnet"),
            }
        }
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CWithdrawAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub wei: Wei,
        pub nonce: u64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CDepositAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub wei: Wei,
        pub nonce: u64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CUserModifyAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub extend_long_term_staking: bool,
        pub nonce: u64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ConvertToMultiSigUserAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub signers: String,
        pub nonce: u64,
    }
}
use arms::{CDepositAction, CUserModifyAction, CWithdrawAction, ConvertToMultiSigUserAction};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    Aux(Aux),
    CWithdraw(CWithdrawAction),
    CDeposit(CDepositAction),
    CUserModify(CUserModifyAction),
    ConvertToMultiSigUser(ConvertToMultiSigUserAction),
    UsdSend(UsdSendAction),
    UsdClassTransfer(UsdClassTransferAction),
    SendAsset(SendAssetAction),
    SetReferrer(SetReferrerAction),
    CreateSubAccount(CreateSubAccountAction),
    SetDisplayName(SetDisplayNameAction),
    RegisterReferrer(RegisterReferrerAction),
    ScheduleCancel(ScheduleCancelAction),
    VaultTransfer(VaultTransferAction),
    NetChildVaultPositions(NetChildVaultPositionsAction),
    CreateVault(CreateVaultAction),
    Liquidate(LiquidateAction),
}
#[derive(Serialize)]
// Companion uses control inlining. This is not a recovered Action variant.
pub struct Aux {
    pub a0: U256,
    pub chain0: Chain,
    pub wei0: u64,
    pub flag0: bool,
    pub a1: U256,
    pub chain1: Chain,
    pub wei1: u64,
    pub flag1: bool,
    pub a2: U256,
    pub chain2: Chain,
    pub wei2: u64,
    pub flag2: bool,
    pub a3: U256,
    pub chain3: Chain,
    pub wei3: u64,
    pub flag3: bool,
    pub a4: U256,
    pub chain4: Chain,
    pub wei4: u64,
    pub flag4: bool,
    pub a5: U256,
    pub chain5: Chain,
    pub wei5: u64,
    pub flag5: bool,
    pub a6: U256,
    pub chain6: Chain,
    pub wei6: u64,
    pub flag6: bool,
    pub a7: U256,
    pub chain7: Chain,
    pub wei7: u64,
    pub flag7: bool,
    pub a8: U256,
    pub chain8: Chain,
    pub wei8: u64,
    pub flag8: bool,
    pub a9: U256,
    pub chain9: Chain,
    pub wei9: u64,
    pub flag9: bool,
    pub a10: U256,
    pub chain10: Chain,
    pub wei10: u64,
    pub flag10: bool,
    pub a11: U256,
    pub chain11: Chain,
    pub wei11: u64,
    pub flag11: bool,
}
fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
