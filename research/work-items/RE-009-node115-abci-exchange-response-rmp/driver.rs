//! Model of the per-user action result that node #115 serializes with rmp-serde 1.3.0 (MIT).
//! Compared: the two Response writers (0x59229a0, 0x5922bd0). Inner (the {"type", "data"} reply payload) follows the
//! variant order of the jump table at 0x914e5c and the payload offsets of RE-017-abci-res-variants-115; its two writers
//! (0x4d8fcd0, 0x4d8ead0) are NOT matched yet (see README). Payload field types are inferences from the payload writers.
//! Flags/Flags2/Flags3 and emit_id are build devices, not claims about the node.
#![allow(dead_code)]
use serde::Serialize;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// 20-byte account address; serialized through serialize_newtype_struct("Address", ..).
#[derive(Serialize, Clone, Copy)]
pub struct Address(pub [u8; 20]);

pub use reply::Inner;
pub mod exchange {
    use serde::{Serialize, Serializer};
    pub struct Address(pub [u8; 20]);
    impl Serialize for Address {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
        }
    }
    pub struct H160(pub [u8; 20]);
    impl Serialize for H160 {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
        }
    }
    pub struct H256(pub [u8; 32]);
    impl Serialize for H256 {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
        }
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum TwapStatus {
        Running {
            #[serde(rename = "twapId")]
            twap_id: u64,
        },
        Error(String),
    }
    #[derive(Serialize)]
    #[serde(rename_all = "lowercase")]
    pub enum CancelStatus {
        Success,
        Error(String),
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum OrderStatus {
        Filled {
            #[serde(rename = "totalSz")]
            total_sz: f64,
            #[serde(rename = "avgPx")]
            avg_px: f64,
            oid: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            cloid: Option<[u8; 16]>,
        },
        Resting {
            oid: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            cloid: Option<[u8; 16]>,
        },
        Error(String),
        WaitingForFill,
        WaitingForTrigger,
    }
    #[derive(Serialize)]
    pub struct TwapOrder { pub status: TwapStatus }
    #[derive(Serialize)]
    pub struct TwapCancel { pub status: CancelStatus }
    #[derive(Serialize)]
    pub struct OrderData { pub statuses: Vec<OrderStatus> }
    #[derive(Serialize)]
    pub struct CancelData { pub statuses: Vec<CancelStatus> }
    #[derive(Serialize)]
    pub struct TrailingStop { pub oid: u64 }
}


pub mod reply {
    use serde::{ser::SerializeStruct, Serialize, Serializer};
    use crate::exchange::*;
    #[derive(Serialize)]
    pub struct Id { pub height: u64, pub tx_index: u64 }
    pub struct Delayed { pub delayed_until: u64, pub id: Id }
    impl Serialize for Delayed {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut seq = s.serialize_struct("Delayed", 2)?;
            seq.serialize_field("delayedUntil", &self.delayed_until)?;
            emit_id(&mut seq, &self.id)?;
            seq.end()
        }
    }
    #[inline(never)]
    fn emit_id<S: SerializeStruct>(s: &mut S, v: &Id) -> Result<(), S::Error> {
        s.serialize_field("id", v)
    }
    /// Build device: other users of the bool field writers with different keys (#115 0x4e0f0d0 has 9 call sites in 6 functions).
    #[derive(serde::Serialize)]
    pub struct Flags { pub a: bool, pub b: bool, pub c: u64 }
    #[derive(serde::Serialize)]
    pub struct Flags2 { pub d: u64, pub e: bool, pub f: u64 }
    #[derive(serde::Serialize)]
    pub struct Flags3 { pub g: bool, pub h: u64, pub i: bool }
    #[inline(never)]
    pub fn encode(v: &Vec<Flags>, w: &Vec<Flags2>, x: &Vec<Flags3>) -> usize {
        let mut s = rmp_serde::Serializer::new(Vec::new());
        v.serialize(&mut s).unwrap();
        w.serialize(&mut s).unwrap();
        x.serialize(&mut s).unwrap();
        s.into_inner().len() + rmp_serde::to_vec(v).unwrap().len() + rmp_serde::to_vec(w).unwrap().len() + rmp_serde::to_vec(x).unwrap().len()
    }
    /// Success payload of an exchange reply: {"type": .., "data": ..}, variant order from the jump table at 0x914e5c.
    #[derive(Serialize)]
    #[serde(tag = "type", content = "data", rename_all = "camelCase")]
    pub enum Inner {
        Order(OrderData),
        Cancel(CancelData),
        CreateVault(H160),
        Liquidation(Vec<u64>),
        TwapOrder(TwapOrder),
        TwapCancel(TwapCancel),
        TrailingStop(TrailingStop),
        CreateSubAccount(Address),
        Token(u64),
        Spot(u64),
        ValidatorVote(bool),
        GovernanceProposal(H256),
        SetGlobal(Vec<String>),
        Delayed(Delayed),
        Default,
    }
}

/// The serialized struct: keys "user" then "res"; rustc places res at 0 and user at 0x28.
#[derive(Serialize)]
pub struct UserResult { pub user: Option<Address>, pub res: Response }

#[inline(never)]
pub fn encode_list(v: &Vec<UserResult>) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    v.serialize(&mut s).unwrap();
    s.into_inner()
}
#[inline(never)]
pub fn encode_list_named(v: &Vec<UserResult>) -> Vec<u8> {
    rmp_serde::to_vec_named(v).unwrap()
}
// Second users of Response::serialize for each serializer type keep it out of line, as in #115 (0x5922bd0, 0x59229a0).
#[inline(never)]
pub fn encode_response(v: &Response) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    v.serialize(&mut s).unwrap();
    s.into_inner()
}
#[inline(never)]
pub fn encode_response_vec(v: &Response) -> Vec<u8> {
    rmp_serde::to_vec(v).unwrap()
}
/// {"status": "ok" | "err", "response": ..}, 0x28 bytes, at offset 0 of UserResult.
macro_rules! response {
    () => {
        #[derive(Serialize)]
        #[serde(tag = "status", content = "response", rename_all = "lowercase")]
        pub enum Response { Ok(Inner), Err(String) }
    };
}
/// Response in a module of its own: its writers are called from another codegen unit and keep the sret pointer in RAX.
pub mod status { use serde::Serialize; use crate::Inner; response!(); }
pub use status::Response;

fn main() {
    let n = std::env::args().count();
    let r = UserResult {
        user: if n > 2 { Some(Address([n as u8; 20])) } else { None },
        res: if n > 3 { Response::Err(String::from("x")) } else { Response::Ok(Inner::Token(n as u64)) },
    };
    let c = encode_response(&r.res).len() + encode_response_vec(&r.res).len();
    let v = vec![r];
    let f = reply::Flags { a: n > 5, b: n > 6, c: n as u64 };
    let c = c + reply::encode(&vec![f], &vec![reply::Flags2 { d: 1, e: n > 7, f: 2 }], &vec![reply::Flags3 { g: n > 8, h: 3, i: n > 9 }]);
    std::process::exit((encode_list(&v).len() + encode_list_named(&v).len() + c) as i32);
}
