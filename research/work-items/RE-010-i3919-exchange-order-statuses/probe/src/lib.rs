//! RE-010 probe (MIT): the exchange action response payloads {"statuses": [...]} of the order and
//! cancel variants and their serde_json / rmp-serde serializers (node 115: JSON 0x518a360, 0x518a710;
//! MessagePack 0x518a280, 0x518a630; cancel status element 0x518a440).
//! The response enum has the 15 variant names read from node 115 (0x4d8fcd0); the payloads of the
//! other variants and OrderStatus are layout stand-ins; type names are invented.
use serde::Serialize;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderStatus { Resting { oid: u64 }, Filled { total_sz: String, avg_px: String, oid: u64 }, Error(String), Success, WaitingForFill, WaitingForTrigger }
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CancelStatus { Success, Error(String) }
#[derive(Serialize)]
pub struct OrderData { pub statuses: Vec<OrderStatus> }
#[derive(Serialize)]
pub struct CancelData { pub statuses: Vec<CancelStatus> }
#[derive(Serialize)] pub struct P1 { pub a: u64 }
#[derive(Serialize)] pub struct P2 { pub b: String }
#[derive(Serialize)] pub struct P3 { pub c: u32, pub d: u64 }
#[derive(Serialize)] pub struct P4 { pub e: Vec<u64> }
#[derive(Serialize)] pub struct P5 { pub f: bool }
#[derive(Serialize)] pub struct P6 { pub g: Option<String> }
#[derive(Serialize)] pub struct P7 { pub h: u16 }
#[derive(Serialize)] pub struct P8 { pub i: i64 }
#[derive(Serialize)] pub struct P9 { pub j: Vec<String> }
#[derive(Serialize)] pub struct P10 { pub k: u8, pub l: String }
#[derive(Serialize)] pub struct P11 { pub m: f64 }
#[derive(Serialize)]
#[serde(tag = "type", content = "data")]
#[serde(rename_all = "camelCase")]
pub enum Resp {
    Default, GovernanceProposal(P1), TwapOrder(P2), SetGlobal(P3), Spot(P4), CreateVault(P5), Liquidation(P6),
    CreateSubAccount(P7), Order(OrderData), Cancel(CancelData), TwapCancel(P8), Delayed(P9), TrailingStop(P10),
    ValidatorVote(P11), Token(P4),
}
#[unsafe(no_mangle)]
pub fn zz_json(r: &Resp, out: &mut Vec<u8>) -> bool { serde_json::to_writer(out, r).is_ok() }
#[unsafe(no_mangle)]
pub fn zz_rmp(r: &Resp, s: &mut rmp_serde::Serializer<Vec<u8>>) -> bool { r.serialize(s).is_ok() }
