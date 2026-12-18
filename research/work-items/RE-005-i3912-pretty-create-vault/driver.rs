pub struct Nonce(u64);
impl Serialize for Nonce {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Nonce", &self.0)
    }
}
#[repr(C)]
pub struct Fee {
    tag: u64,
    value: u64,
}
impl Serialize for Fee {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.tag == 1 {
            s.serialize_some(&self.value)
        } else {
            s.serialize_none()
        }
    }
}
#[derive(Serialize)]
pub struct Text(String);
#[repr(C)]
pub struct CreateVaultAction {
    pub max_usdc_fee: Fee,
    pub name: Text,
    pub description: Text,
    pub initial_usd: u64,
    pub nonce: Nonce,
}
impl Serialize for CreateVaultAction {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let n = 4 + usize::from(self.max_usdc_fee.tag != 0);
        let mut m = s.serialize_struct("CreateVaultAction", n)?;
        m.serialize_field("name", &self.name)?;
        m.serialize_field("description", &self.description)?;
        m.serialize_field("initialUsd", &{ self.initial_usd })?;
        m.serialize_field("nonce", &self.nonce)?;
        if self.max_usdc_fee.tag != 0 {
            m.serialize_field("maxUsdcFee", &self.max_usdc_fee)?;
        }
        m.end()
    }
}
use node115_alt_trading_action_serialize::payloads::*;
use serde::Serialize;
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
    Extra(Extra),
    CreateVault(CreateVaultAction),
    CDeposit2(CDepositAction2),
    TwapCancel(TwapCancelAction),
    EvmRawTx(EvmRawTxAction),

    #[serde(rename(serialize = "NetChildVaultPositionsAction"))]
    NetChildVaultPositions(sets::NetChildVaultPositionsAction),
    CreateSubAccount(CreateSubAccountAction),
    SetDisplayName(SetDisplayNameAction),
    VaultTransfer(VaultTransferAction),
}
fn main() {
    type Writer<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    black_box(
        serde_json::ser::optional_entry::<<Writer as serde::Serializer>::SerializeMap, Fee>
            as fn(_, _, _) -> _,
    );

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
pub struct Extra {
    count: usize,
    name: &'static str,
    values: Vec<(&'static str, u64)>,
}
impl Serialize for Extra {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut map = s.serialize_struct(self.name, self.count)?;
        for (key, value) in &self.values {
            map.serialize_field(key, value)?;
        }
        map.end()
    }
}
