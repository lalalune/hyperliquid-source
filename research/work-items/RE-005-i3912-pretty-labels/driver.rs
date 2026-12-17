use node115_alt_trading_action_serialize::payloads::*;
use serde::Serialize;
mod labels {
    use super::*;
    #[derive(Serialize)]
    pub struct Label(pub String);
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SetDisplayNameAction {
        pub display_name: Label,
    }
    #[derive(Serialize)]
    pub struct CreateSubAccountAction {
        pub name: Label,
    }
}
use labels::{CreateSubAccountAction, SetDisplayNameAction};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    CWithdraw(CWithdrawAction),
    CDeposit(CDepositAction),
    CUserModify(CUserModifyAction),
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
fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
