//! Probe for node 115 FDEs 0x51c15a0 and 0x5b1be90 (MIT). It is compiled by build.sh and never run.
//! The event type is copied from research/work-items/RE-010-node115-vote-event-handlers/events.rs; the other
//! types are layout stand-ins read from the drop code (offsets, element sizes, the jump table), not the node names.
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type U<const N: usize> = [u64; N];

pub type User = [u8; 20];
pub type Hash = [u8; 32];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time([u32; 3]);
pub struct Log(u8);

#[repr(C)]
pub struct Named(String, u64);
#[repr(C)]
pub struct Late([u64; 2], String, String);
#[repr(C)]
pub struct Wide(String, String, String, String, [u64; 10]);

/// 176 bytes. Only `Added` is built here. The drop code shows which strings the other tags hold, but not
/// their plain fields, so `u64` stands for "nothing to drop".
pub enum Event {
    Added { usd: f64, other: u64, price: f64 },
    V1(u64),
    V2(u64),
    V3(u64),
    V4(u64),
    V5(u64),
    V6(u64),
    V7(u64),
    V8(String, String),
    V9(String, String),
    V10(String, Vec<Named>),
    V11(String),
    V12(u64),
    V13(u64),
    V14(u64),
    V15(Late),
    V16(String),
    V17(String),
    V18(String),
    V19(String),
    V20(String),
    V21(Wide),
    V22(String),
    V23(String, String),
    V24(String),
}

/// 72-byte element: a string at +0 and plain data.
#[repr(C)]
pub struct Row72(String, U<6>);
/// Capacity-niche enum: the vector arm is the larger one (vector and a plain word), so the map fits at +8.
/// The map type matches the B-tree drop at 0x5246190 (320-byte leaves: 11 keys of 20 bytes, 11 u64 values).
pub enum ListOrMap { List(Vec<[u8; 32]>, u64), Map(BTreeMap<[u8; 20], u64>) }
/// The dropped enum. Tags 0, 1, 2 and 6 own nothing; tag 3 is the untagged arm whose vector capacity at +0
/// carries the niche; tag 7 is the last arm (the switch default).
pub enum Entry { T0, T1, T2, T3(Vec<User>, Event), T4(ListOrMap), T5(Vec<Row72>), T6, T7(String) }

fn keep<T>() { black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T)); }

// The node calls the event and map drops out of line from several functions; taking their addresses here gives
// them the extra users that keep them out of line in this probe too (a build device, not a claim about callers).
fn main() {
    keep::<Entry>();
    keep::<Event>();
    keep::<BTreeMap<[u8; 20], u64>>();
}
