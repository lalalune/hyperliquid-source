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

use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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
        #[inline(always)]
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

type Map<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
fn main() {
    use serde::ser::SerializeMap;
    black_box(Map::serialize_entry::<str, VoteEthDepositAction> as fn(_, _, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
