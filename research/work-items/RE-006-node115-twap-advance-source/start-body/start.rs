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

#[repr(C)]
pub struct Order {
    pub params: [u64; 5],
    pub millis: u64,
    pub filled: u64,
    pub other: u64,
    pub counter: u64,
    pub due: Time,
    pub user: User,
}

#[repr(C)]
pub struct Event {
    pub tag: u64,
    pub detail: [Slot<u64>; 15],
    pub status: u64,
    reserved: [Slot<u64>; 2],
    pub id: u64,
    pub time: [u8; 12],
    pub user: User,
    tail: [Slot<u64>; TAIL],
}

#[repr(C)]
pub struct Key(pub u64, pub Time, pub User);
#[repr(C)]
pub struct Tracker(pub [usize; 3], pub [usize; 5]);
#[repr(C)]
struct Entry(*mut usize, [Slot<usize>; 7]);

#[cfg(not(test))]
extern "Rust" {
    fn describe(order: &Order, context: usize) -> [Slot<u64>; 15];
    fn release(event: &mut Event);
    fn enqueue(heap: &mut [usize; 3], key: Key);
    fn lookup(users: &mut [usize; 5], user: User) -> Entry;
    fn resolve(entry: &mut Entry) -> *mut usize;
    fn insert(map: &mut usize, id: u64, order: &Order) -> Slot<Order>;
}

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
    // Time is repr(C) with three consecutive u32 fields and no padding.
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
    events.push(Event {
        tag: 4,
        detail: unsafe { describe(&order, context) },
        status: 1 << 63,
        reserved: [Slot::uninit(); 2],
        id,
        time,
        user,
        tail: [Slot::uninit(); TAIL],
    });
    unsafe {
        enqueue(&mut tracker.0, Key(id, due, user));
        let map = resolve(&mut lookup(&mut tracker.1, user));
        // Resolver contract returns the selected live map in tracker storage.
        insert(&mut *map, id, &order);
    }
}

#[cfg(test)]
include!("cases.rs");
