use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
enum Map {
    Small(VecDeque<(Key, u64)>),
    Large(BTreeMap<Key, u64>),
}
#[repr(C)]
struct Tc {
    map: Map,
    rest: [u64; 4],
}
#[repr(C)]
struct Block {
    signers: Vec<Key>,
    qc: [u64; 9],
    tc: Option<Tc>,
    tail: [u64; 11],
}
enum Incoming {
    Tx(u64),
    Block(Block),
    Vote(u64),
    Timeout(u64),
    Tc(Tc),
    Beat(u64),
    Ack(u64),
}
enum Received {
    Message(Incoming),
    ExternalTx(u64),
    Request(u64),
    RpcFailed(u64),
}
enum Outgoing {
    Block(Block),
    Client(Vec<[u8; 32]>),
    Vote(u64),
    Timeout(u64),
    Tc(Tc),
    Beat(u64),
    Ack(u64),
    Tx(u64),
    Rpc(u64),
}
#[cfg_attr(json, derive(serde::Serialize))]
#[repr(u8)]
// Variant names and inert payloads model layout only.
enum Proposer {
    F0,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    F13,
    F14,
    F15,
    Pair(String, String),
    F17,
    F18,
    One(String),
    F20,
    F21,
    F22,
    F23,
    F24,
    F25,
    F26,
    F27,
    F28,
    F29,
    F30,
    F31,
    Other(String),
    Wide([u64; 8]),
}
#[cfg_attr(json, derive(serde::Serialize))]
#[repr(u8)]
enum Cause {
    Qc,
    Tc {
        suspect: u8,
        last_vote_round: u64,
        proposer: Proposer,
        next_proposer: Proposer,
    },
}
#[cfg_attr(json, derive(serde::Serialize))]
struct Change {
    prev_round: u64,
    round: u64,
    reason: Cause,
}
const _: () = {
    assert!(size_of::<Block>() == 248 && std::mem::offset_of!(Block, tc) == 96);
    assert!(size_of::<(Key, u64)>() == 32 && size_of::<Proposer>() == 72);
    assert!(size_of::<Change>() == 176 && std::mem::offset_of!(Change, reason) == 0);
    assert!(std::mem::offset_of!(Change, prev_round) == 160);
    assert!(std::mem::offset_of!(Change, round) == 168);
};
#[inline(never)]
fn visit(m: Map, f: fn(Key, u64)) {
    match m {
        Map::Small(q) => q.into_iter().for_each(|(k, v)| f(k, v)),
        Map::Large(t) => t.into_iter().for_each(|(k, v)| f(k, v)),
    }
}
#[no_mangle]
pub fn roots() {
    black_box(std::ptr::drop_in_place::<Received> as *const ());
    black_box(std::ptr::drop_in_place::<Outgoing> as *const ());
    black_box(std::ptr::drop_in_place::<Block> as *const ());
    black_box(std::ptr::drop_in_place::<Change> as *const ());
    #[cfg(json)]
    black_box(render as *const ());
    black_box(visit as *const ());
}

#[cfg(json)]
#[inline(never)]
fn render(c: Change) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(c)
}
