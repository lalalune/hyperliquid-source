// MIT. Static Rust ABI probe. This file is combined with the concise cleanup types.
// Only event is a comparison target. The extern declarations model open boundaries.
type Json = serde_json::Value;

#[repr(C)]
struct Execution<'a>([u64; 1], &'a [(u64, Vec<Key>)], [u64; 15], u64);
#[derive(serde::Serialize)]
struct State<'a> {
    round: u64,
    round_to_jailed_validators: &'a [(u64, Vec<Key>)],
}
enum Event<'a> {
    In(&'a Inbound),
    State(&'a Execution<'a>),
    Out(&'a Packet),
    Status(&'a Status),
    Change(Change),
}
#[repr(C)]
struct Packet {
    tag: u64,
    contents: [u64; 18],
}
extern "Rust" {
    fn incoming_other(p: &Inbound) -> Envelope;
    fn message(p: &Inbound) -> &Message;
    fn outgoing_other(p: &Packet) -> Outgoing;
    fn tc(p: &[u64; 18]) -> Tc;

    fn now() -> [u32; 3];
    fn store(w: &mut u64, time: [u32; 3], row: ([u32; 3], (&'static str, Json)));
}
// Only the nested Tc branch is modeled. Other conversions are external.
#[repr(C)]
struct Inbound {
    tag: u64,
    payload: usize,
}
#[repr(C)]
struct Message {
    packet: Packet,
    rest: [u64; 28],
    sender: Key,
}
#[inline(never)]
fn receive(p: &Inbound) -> Envelope {
    if p.tag == 1 << 63 {
        let m = unsafe { message(p) };
        if m.packet.tag == (1 << 63) + 1 {
            return Envelope {
                msg: Received::Message(Incoming::Tc(unsafe { tc(&m.packet.contents) })),
                sender: m.sender,
            };
        }
    }
    unsafe { incoming_other(p) }
}
#[inline(never)]
fn send(p: &Packet) -> Outgoing {
    if p.tag == 0x8000000000000003 {
        Outgoing::Tc(unsafe { tc(&p.contents) })
    } else {
        unsafe { outgoing_other(p) }
    }
}
#[inline(never)]
fn write(w: &mut u64, row: (&'static str, Json)) -> [u32; 3] {
    let time = unsafe { now() };
    unsafe { store(w, time, (time, row)) };
    time
}
#[inline]
fn json<T: serde::Serialize>(v: T) -> Json {
    shorten(to_value(v).unwrap_or_else(|_| Json::Null))
}
#[no_mangle]
pub fn event(w: &mut u64, e: Event) {
    match e {
        Event::In(p) => {
            write(w, ("in", json(receive(p))));
        }
        Event::State(p) => {
            write(
                w,
                (
                    "execution state",
                    json(State {
                        round: p.3,
                        round_to_jailed_validators: p.1,
                    }),
                ),
            );
        }
        Event::Out(p) => {
            write(w, ("out", json(send(p))));
        }
        Event::Status(p) => {
            write(w, ("status", json(p)));
        }
        Event::Change(p) => {
            write(w, ("round advance", json(p)));
        }
    }
}

use serde_json::to_value;
#[derive(serde::Serialize)]
struct Status {
    round: u64,
    last_vote_round: u64,
    last_commit_round: u64,
    qc_round: u64,
    jailed_validators: Map,
}
#[no_mangle]
pub fn roots() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(std::ptr::drop_in_place::<Outgoing> as *const ());
    black_box(std::ptr::drop_in_place::<Received> as *const ());
    black_box(visit as *const ());
}
#[inline(never)]
fn visit(m: Map, f: fn(Key, u64)) {
    match m {
        Map::Small(q) => q.into_iter().for_each(|(k, v)| f(k, v)),
        Map::Large(t) => t.into_iter().for_each(|(k, v)| f(k, v)),
    }
}

#[repr(C)]
#[derive(serde::Serialize)]
struct Envelope {
    msg: Received,
    sender: Key,
}

const _: () = {
    assert!(size_of::<Envelope>() == 272);
    assert!(size_of::<Event>() == 176);
    assert!(std::mem::offset_of!(Message, sender) == 376);
    assert!(std::mem::offset_of!(Execution, 3) == 144);
    assert!(std::mem::offset_of!(State, round) == 16);
};
