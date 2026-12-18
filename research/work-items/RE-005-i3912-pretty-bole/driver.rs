pub struct Flag(u8);
impl Serialize for Flag {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(self.0 & 1 != 0)
    }
}
pub struct Dex(String);
impl Serialize for Dex {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}
pub struct Hip3LiquidatorTransferAction {
    pub dex: Dex,
    pub ntl: u64,
    pub is_deposit: u8,
}
impl Serialize for Hip3LiquidatorTransferAction {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut map = s.serialize_struct("Hip3LiquidatorTransferAction", 3)?;
        map.serialize_field("dex", &self.dex)?;
        map.serialize_field("ntl", &{ self.ntl })?;
        map.serialize_field("isDeposit", &Flag(self.is_deposit))?;
        map.end()
    }
}
use serde::Serialize;
pub struct Token(u64);
impl Serialize for Token {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Token", &self.0)
    }
}
#[repr(C)]
pub struct SystemBoleAction {
    wei: Option<u64>,
    token: Token,
    operation: node115_alt_trading_action_serialize::types::BoleOperation,
}
impl Serialize for SystemBoleAction {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut map = s.serialize_struct("SystemBoleAction", 3)?;
        map.serialize_field("operation", &self.operation)?;
        map.serialize_field("token", &self.token)?;
        optional(&mut map, "wei", &self.wei);
        map.end()
    }
}
#[inline(never)]
fn optional<S: serde::ser::SerializeStruct>(s: &mut S, k: &'static str, v: &Option<u64>) {
    s.serialize_field(k, v).expect("writing a number to Vec")
}
mod sets {
    use super::*;
    pub struct Assets(std::collections::BTreeSet<u32>);
    impl Serialize for Assets {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            write_assets(s, &self.0)
        }
    }
    #[inline(never)]
    pub fn write_assets<S: serde::Serializer>(
        s: S,
        set: &std::collections::BTreeSet<u32>,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(set.len()))?;
        for item in set {
            seq.serialize_element(item)?;
        }
        seq.end()
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct NetChildVaultPositionsAction {
        pub child_vault_addresses: Addresses,
        pub assets: Assets,
    }
    use super::Addresses;
}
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
    pub struct Bytes(pub Vec<u8>);

    #[inline(never)]
    pub fn text<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        node115_alt_trading_action_serialize::hex::serialize_text(bytes, s)
    }

    impl Serialize for Bytes {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            text(&self.0, s)
        }
    }
    #[derive(Serialize)]
    pub struct EvmRawTxAction {
        pub data: Bytes,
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
    #[serde(rename(serialize = "SystemBoleAction"))]
    SystemBole(SystemBoleAction),
    Hip3LiquidatorTransfer(Hip3LiquidatorTransferAction),
    CDeposit2(CDepositAction2),
    TwapCancel(TwapCancelAction),
    EvmRawTx(EvmRawTxAction),

    #[serde(rename(serialize = "NetChildVaultPositionsAction"))]
    NetChildVaultPositions(sets::NetChildVaultPositionsAction),
    CreateSubAccount(CreateSubAccountAction),
    SetDisplayName(SetDisplayNameAction),
}
fn main() {
    type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    black_box(optional::<<&mut Writer<'_> as serde::Serializer>::SerializeStruct> as *const ());
    black_box(
        labels::text::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
            as fn(_, _) -> _,
    );

    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}

mod addresses {
    use super::*;
    use node115_alt_trading_action_serialize::types::Address;
    pub struct Addresses(std::collections::BTreeSet<Address>);
    impl Serialize for Addresses {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            write_addresses(s, &self.0)
        }
    }
    #[inline(never)]
    pub fn write_addresses<S: serde::Serializer>(
        s: S,
        set: &std::collections::BTreeSet<Address>,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(set.len()))?;
        for item in set {
            seq.serialize_element(item)?;
        }
        seq.end()
    }
}
use addresses::Addresses;
