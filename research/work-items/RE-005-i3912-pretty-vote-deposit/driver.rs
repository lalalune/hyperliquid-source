#[inline(never)]
fn encode<S: serde::Serializer>(output: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.len() > output.len().saturating_sub(2) / 2 {
        return Err(serde::ser::Error::custom("short buffer"));
    }
    node115_alt_trading_action_serialize::hex::serialize_raw(output, bytes, s)
}
pub struct Fixed<const N: usize, const M: usize>(pub [u8; N]);
pub type Address = Fixed<20, 42>;
impl<const N: usize, const M: usize> Serialize for Fixed<N, M> {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; M];
        encode(&mut text, &self.0, s)
    }
}
use node115_alt_trading_action_serialize::types::EthEventKind;
pub struct EthEventId {
    pub b: u64,
    pub t: u64,
    pub e: EthEventKind,
    pub i: u64,
    pub h: Fixed<32, 66>,
}

impl Serialize for EthEventId {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let x = self;
        let mut m = s.serialize_struct("EthEventId", 5)?;
        m.serialize_field("b", &x.b)?;
        m.serialize_field("t", &x.t)?;
        m.serialize_field("e", &x.e)?;
        m.serialize_field("i", &x.i)?;
        m.serialize_field("h", &x.h)?;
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
    #[serde(rename(serialize = "VoteEthDepositAction"))]
    VoteEthDeposit(VoteEthDepositAction),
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
    black_box(
        encode::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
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

use arms::VoteEthDepositAction;

mod arms {
    use super::*;
    #[repr(C)]
    pub struct VoteEthDepositAction {
        pub usd: u64,
        pub eth_id: EthEventId,
        pub user: Address,
    }
    impl Serialize for VoteEthDepositAction {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("VoteEthDepositAction", 3)?;
            m.serialize_field("user", &self.user)?;
            m.serialize_field("usd", &{ self.usd })?;
            m.serialize_field("ethId", &self.eth_id)?;
            m.end()
        }
    }
}
