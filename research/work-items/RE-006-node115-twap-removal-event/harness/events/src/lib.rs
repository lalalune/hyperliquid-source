//! Stand-in for the crate with the node's event types. Variant 4 of both enums carries the last state of a TWAP.
use std::num::NonZeroI32;

/// 20-byte account address.
pub type User = [u8; 20];
/// Block time: a non-zero date and two words, as in chrono's NaiveDateTime.
#[derive(Clone, Copy)]
pub struct Time { pub date: NonZeroI32, pub secs: u32, pub frac: u32 }
/// Display record of a TWAP; only its size and its first field (a string) matter here.
pub struct View { pub coin: String, pub words: [u64; 9], pub user: User, pub flags: [bool; 3] }
const _: [(); 0x78] = [(); std::mem::size_of::<View>()];
/// Why the record was written. The text variant sits between variants without data: the drop test of the node is `test cap, cap; js`.
pub enum Status { Activated, Terminated, Finished, Error(String), WaitingForTrigger }
pub struct TwapState { pub view: View, pub status: Status }
const _: [(); 0x90] = [(); std::mem::size_of::<TwapState>()];
pub struct TwapEvent { pub state: TwapState, pub id: u64, pub time: Time, pub user: User }
const _: [(); 0xb8] = [(); std::mem::size_of::<TwapEvent>()];
impl TwapEvent {
    #[inline]
    pub fn new(status: Status, user: User, time: Time, view: View, id: u64) -> Self {
        Self { state: TwapState { view, status }, id, time, user }
    }
}

/// Event type of the perpetual market (0x2b8 bytes). The other variants are stand-ins that fix the size and need a drop.
#[repr(u64)]
pub enum Event {
    Text(String) = 0,
    Texts(Vec<String>) = 1,
    Boxed(Box<dyn std::any::Any>) = 2,
    Words([u64; 0x2b8 / 8 - 1]) = 3,
    Twap(TwapEvent) = 4,
}
const _: [(); 0x2b8] = [(); std::mem::size_of::<Event>()];
/// Event type of the spot market (0x2c8 bytes).
#[repr(u64)]
pub enum SpotEvent {
    Text(String) = 0,
    Texts(Vec<String>) = 1,
    Boxed(Box<dyn std::any::Any>) = 2,
    Words([u64; 0x2c8 / 8 - 1]) = 3,
    Twap(TwapEvent) = 4,
}
const _: [(); 0x2c8] = [(); std::mem::size_of::<SpotEvent>()];

/// Users of `Vec::push` in the crate of the types: `RawVec::grow_one` is `#[inline(never)]`, so rustc shares these instances
/// with the crates downstream, which call them through the GOT as the node does.
#[inline(never)]
pub fn record(events: &mut Vec<Event>, event: Event) { events.push(event) }
#[inline(never)]
pub fn record_spot(events: &mut Vec<SpotEvent>, event: SpotEvent) { events.push(event) }
