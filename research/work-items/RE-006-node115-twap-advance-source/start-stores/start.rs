//! Standalone ABI experiment for the two TWAP start owners.
#![crate_type = "lib"]
use std::mem::MaybeUninit as Slot;

const TAIL: usize = if cfg!(wide) { 65 } else { 63 };
type User = [u8; 20];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub u32, pub u32, pub u32);

#[repr(C)]
pub struct Request<'a> {
    pub params: [u64; 5],
    pub context: usize,
    pub events: &'a mut Vec<Event>,
    pub id: u64,
    pub time: Time,
    pub due: Time,
    pub user: User,
}

#[repr(packed(8))]
pub struct Order {
    pub user: User,
    pub params: [u64; 5],
    pub millis: u64,
    pub due: Time,
    pub filled: u64,
    pub other: u64,
    pub counter: u64,
}

#[repr(u64)]
pub enum Event {
    Started(Payload) = 4,
    Other([Slot<u64>; TAIL + 23]) = 5,
}
#[repr(packed(8))]
#[allow(dead_code)]
pub struct Payload {
    user: User,
    detail: [Slot<u64>; 15],
    status: u64,
    reserved: [Slot<u64>; 2],
    id: u64,
    time: Time,
}
pub struct Key(pub Time, pub User, pub u64);
#[repr(C)]
pub struct Tracker(pub [usize; 3], pub [usize; 5]);
#[repr(C)]
struct Entry(*mut usize, [Slot<usize>; 7]);

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}

fn millis(Time(date, seconds, nanos): Time) -> u64 {
    let mut y = ((date as i32) >> 13) - 1;
    let mut adjustment = 0;
    if y < 0 {
        let cycles = 1 + (-y / 400);
        y += 400 * cycles;
        adjustment -= 146097 * cycles;
    }

    let ordinal = ((date >> 4) & 511) as i32 + adjustment;
    let years = (1461 * y) >> 2;
    let century = y / 100;
    let days = ordinal - century + years + (century >> 2) - 719163;
    let sec = i64::from(days) * 86400 + i64::from(seconds);
    (i64::from(nanos / 1000000) + sec * 1000).max(0) as u64
}

#[no_mangle]
pub fn start(tracker: &mut Tracker, req: Request<'_>) {
    let user = req.user;
    let id = req.id;
    // Preserve the packed timestamp as a byte copy. Time is three repr(C) u32s,
    // with no padding and every bit pattern valid in either direction.
    let time = unsafe { (&req.time as *const Time).cast::<[u8; 12]>().read() };
    let due = req.due;
    let params = req.params;
    let context = req.context;
    let events = req.events;
    let stamp = millis(req.time);
    let order = Order {
        user,
        params,
        millis: stamp,
        due,
        filled: 0,
        other: 0,
        counter: 1,
    };
    events.push(Event::Started(Payload {
        time: unsafe { std::mem::transmute::<[u8; 12], Time>(time) },
        detail: unsafe { describe(&order, context) },
        user,
        status: 1 << 63,
        reserved: [Slot::uninit(); 2],
        id,
    }));
    unsafe {
        enqueue(&mut tracker.0, Key(due, user, id));
        let map = resolve(&mut lookup(&mut tracker.1, user));
        // Resolver contract returns the selected live map in tracker storage.
        insert(&mut *map, id, &order);
    }
}

#[cfg(test)]
include!("../start-local/cases.rs");
#[cfg(not(test))]
use local::*;
#[cfg(not(test))]
mod local {
    use super::*;
    mod external {
        use super::*;
        extern "Rust" {
            #[link_name = "boundary_describe"]
            pub(super) fn describe(order: &Order, context: usize) -> [Slot<u64>; 15];
            #[link_name = "boundary_release"]
            pub(super) fn release(event: &mut Event);
            #[link_name = "boundary_enqueue"]
            pub(super) fn enqueue(heap: &mut [usize; 3], key: Key);
            #[link_name = "boundary_lookup"]
            pub(super) fn lookup(users: &mut [usize; 5], user: User) -> Entry;
            #[link_name = "boundary_resolve"]
            pub(super) fn resolve(entry: &mut Entry) -> *mut usize;
            #[link_name = "boundary_insert"]
            pub(super) fn insert(map: &mut usize, id: u64, order: &Order) -> Slot<Order>;
        }
    }
    #[inline(never)]
    pub(super) unsafe fn describe(o: &Order, c: usize) -> [Slot<u64>; 15] {
        external::describe(o, c)
    }
    #[inline(never)]
    pub(super) unsafe fn release(e: &mut Event) {
        external::release(e)
    }
    #[inline(never)]
    pub(super) unsafe fn enqueue(h: &mut [usize; 3], k: Key) {
        external::enqueue(h, k)
    }
    #[inline(never)]
    pub(super) unsafe fn lookup(u: &mut [usize; 5], k: User) -> Entry {
        external::lookup(u, k)
    }
    #[inline(never)]
    pub(super) unsafe fn resolve(e: &mut Entry) -> *mut usize {
        external::resolve(e)
    }
    #[inline(never)]
    pub(super) unsafe fn insert(m: &mut usize, i: u64, o: &Order) -> Slot<Order> {
        external::insert(m, i, o)
    }
}
