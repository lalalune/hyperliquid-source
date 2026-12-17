//! Clean-room model of #115 0x4ec8a50: derive(Serialize) for the consensus enum MsgConcise,
//! monomorphized for serde_json::value::Serializer. Only built, never run.
use serde::Serialize;
use std::hint::black_box;

// Payload stand-ins. #115 shows only that each variant is a newtype whose value is passed by
// reference to its own serialize_newtype_variant::<T> instance, and that Block is the dataful
// variant (payload at +0, niche in word 0); the other payloads sit at +8.
#[derive(Serialize)]
pub struct TxT { a: u64, b: u64 }
#[derive(Serialize)]
pub struct BlockT { v: Vec<u64>, r: u64, x: u64 }
#[derive(Serialize)]
pub struct VoteT { r: u64, h: u32 }
#[derive(Serialize)]
pub struct TimeoutT { r: u64 }
#[derive(Serialize)]
pub struct TcT { r: u64, s: u8 }
#[derive(Serialize)]
pub struct HbT { id: u64 }
#[derive(Serialize)]
pub struct HbAckT { id: u32 }

/// Type and variant names and order are read from #115 (.rodata strings and variant indices).
#[derive(Serialize)]
pub enum MsgConcise { Tx(TxT), Block(BlockT), Vote(VoteT), Timeout(TimeoutT), Tc(TcT), Heartbeat(HbT), HeartbeatAck(HbAckT) }

/// A struct field of type MsgConcise, serialized through serde_json::to_value, mirrors the
/// #115 caller 0x510fd4a (a serde_json value serialize_field-style function).
#[derive(Serialize)]
pub struct Outer { id: u64, msg: MsgConcise }

#[inline(never)]
pub fn j1(m: &Outer) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(7) }

fn main() {
    let v: &[u8] = black_box(&[]);
    let m: &Outer = unsafe { &*(v.as_ptr() as *const Outer) };
    black_box(j1(m));
}
