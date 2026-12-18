use node115_alt_trading_action_serialize::payloads::*;
use serde::Serialize;
mod labels {
    pub struct CDepositAction2 {
        pub wei: u64,
    }
    pub struct TwapCancelAction {
        pub a: u32,
        pub t: u64,
    }
    impl Serialize for CDepositAction2 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut map = s.serialize_struct("CDepositAction2", 1)?;
            map.serialize_field("wei", &{ self.wei })?;
            map.end()
        }
    }
    impl Serialize for TwapCancelAction {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut map = s.serialize_struct("TwapCancelAction", 2)?;
            map.serialize_field("a", &{ self.a })?;
            map.serialize_field("t", &{ self.t })?;
            map.end()
        }
    }
    pub struct Bytes(pub Vec<u8>, pub usize);
    use super::format::text;
    impl Serialize for Bytes {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            text(&self.0, s)
        }
    }
    #[derive(Serialize)]
    pub struct EvmRawTxAction {
        pub data: node115_alt_trading_action_serialize::types::Unvalidated<Bytes>,
    }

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
use labels::{
    CDepositAction2, CreateSubAccountAction, EvmRawTxAction, SetDisplayNameAction, TwapCancelAction,
};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    CDeposit2(CDepositAction2),
    TwapCancel(TwapCancelAction),
    EvmRawTx(EvmRawTxAction),
    CreateSubAccount(CreateSubAccountAction),
    SetDisplayName(SetDisplayNameAction),
    VaultTransfer(VaultTransferAction),
    UsdSend(UsdSendAction),
    SendAsset(SendAssetAction),
}
fn main() {
    black_box(
        format::text::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
            as fn(_, _) -> _,
    );

    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
mod format {
    #[inline(never)]
    pub fn text<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        node115_alt_trading_action_serialize::hex::serialize_text(bytes, s)
    }
}
