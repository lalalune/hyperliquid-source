//! Spot TWAP tracker layout and out-of-line step stand-ins (`0x5a13f70` / `0x5a14c30`). MIT.
use crate::l1_map::{entry::Entry, L1Map};
use crate::time::Time;
use std::{cmp::Reverse, collections::BinaryHeap};

pub type User = [u8; 20];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Due(pub Time, pub User, pub u64);

#[repr(C)]
pub struct Tracker<T, U> {
    pub queue: BinaryHeap<Reverse<Due>>,
    pub live: L1Map<User, L1Map<u64, T>>,
    pub waiting: L1Map<User, L1Map<u64, U>>,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Spec {
    pub asset: usize,
    pub sz: u64,
    pub seconds: f64,
    pub limit_px: u64,
    pub reduce_only: bool,
    pub randomize: bool,
    pub is_buy: bool,
}

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct SpotSpec(pub Spec);

#[derive(Clone, Copy)]
pub struct SpotRunning {
    pub user: User,
    pub spec: SpotSpec,
    pub time: u64,
    pub due: Time,
    pub executed_sz: u64,
    pub executed_ntl: u64,
    pub slices: u64,
}
const _: () = {
    use std::mem::{offset_of as o, size_of};
    assert!(
        o!(SpotRunning, spec) == 0
            && o!(SpotRunning, time) == 0x28
            && o!(SpotRunning, executed_sz) == 0x30
            && o!(SpotRunning, executed_ntl) == 0x38
            && o!(SpotRunning, slices) == 0x40
            && o!(SpotRunning, due) == 0x48
            && o!(SpotRunning, user) == 0x54
            && size_of::<SpotRunning>() == 0x68
    );
};

#[derive(Clone, Copy)]
pub struct SpotTrigger {
    pub user: User,
    pub trigger: (u64, bool),
    pub spec: SpotSpec,
    pub time: u64,
}
const _: [(); 0x58] = [(); size_of::<SpotTrigger>()];

pub struct SpotMeta(pub [u64; 11]);

pub struct Record {
    pub limit_px: Option<f64>,
    pub coin: String,
    pub words: [u64; 10],
}
const _: [(); 0x78] = [(); size_of::<Record>()];

pub enum Status {
    Text(String),
    Active,
    Done,
    Stopped,
    Failed,
    Waiting,
}

pub struct Row {
    pub user: User,
    pub time: Time,
    pub record: Record,
    pub status: Status,
    pub id: u64,
}
const _: () = {
    use std::mem::offset_of as o;
    assert!(
        o!(Row, record) == 0
            && o!(Row, status) == 0x78
            && o!(Row, id) == 0x90
            && o!(Row, time) == 0x98
            && o!(Row, user) == 0xa4
    );
};

#[repr(u64)]
pub enum Event<const N: usize> {
    A(Box<dyn Send>) = 0,
    Twap(Row) = 4,
    Wide([u64; N]) = 5,
}
const _: [(); 0x2c8] = [(); size_of::<Event<88>>()];

#[repr(C)]
pub struct Wide {
    pub words: [u64; 9],
    pub next_id: u64,
    pub rest: [u64; 2],
    pub time: Time,
    pub pad: [u64; 4],
    pub spot: SpotMeta,
    pub more: [u64; 585],
}

#[repr(C)]
pub struct State {
    pub words: [u64; 9],
    pub next_id: u64,
    pub rest: [u64; 2],
    pub time: Time,
    pub pad: [u64; 4],
    pub spot: SpotMeta,
    pub more: [u64; 219],
}
const _: () = {
    use std::mem::offset_of as o;
    assert!(o!(Wide, time) == 0x60 && o!(Wide, spot) == 0x90);
    assert!(o!(State, time) == 0x60 && o!(State, spot) == 0x90);
};

#[inline(never)]
pub fn running_spot(r: &SpotRunning, m: &SpotMeta) -> Record {
    Record {
        limit_px: (r.spec.0.limit_px != 0).then(|| m.0[r.spec.0.asset] as f64),
        coin: format!("{:x}", m.0[1]),
        words: [r.time; 10],
    }
}

impl<T, U> Tracker<T, U> {
    #[inline(never)]
    pub fn take(&mut self, user: User, id: u64) -> Option<T> {
        let orders = self.live.get_mut(&user)?;
        let order = orders.remove(&id)?;
        if orders.is_empty() {
            self.live.remove(&user);
        }
        Some(order)
    }

    #[inline(never)]
    pub fn unwait(&mut self, user: &User, id: u64) -> Option<U> {
        if let Entry::Occupied(mut entry) = self.waiting.entry(*user) {
            let result = entry.get_mut().remove(&id);
            if entry.get().is_empty() {
                entry.remove_entry();
            }
            result
        } else {
            None
        }
    }
}

/// Stand-in for `0x5a13f70` (spot TWAP step, first copy).
#[inline(never)]
pub fn advance_spot_wide(
    t: &mut Tracker<SpotRunning, SpotTrigger>,
    user: &User,
    id: u64,
    state: &Wide,
    events: &mut Vec<Event<88>>,
) {
    if let Some(order) = t.live.entry(*user).or_default().get_mut(&id) {
        order.slices = order.slices.saturating_add(1);
        events.push(Event::Twap(Row {
            user: *user,
            time: state.time,
            record: running_spot(order, &state.spot),
            status: Status::Active,
            id,
        }));
    }
}

/// Stand-in for `0x5a14c30` (spot TWAP step, second copy).
#[inline(never)]
pub fn advance_spot(
    t: &mut Tracker<SpotRunning, SpotTrigger>,
    user: &User,
    id: u64,
    state: &State,
    events: &mut Vec<Event<88>>,
) {
    if let Some(order) = t.live.entry(*user).or_default().get_mut(&id) {
        order.slices = order.slices.saturating_add(1);
        events.push(Event::Twap(Row {
            user: *user,
            time: state.time,
            record: running_spot(order, &state.spot),
            status: Status::Active,
            id,
        }));
    }
}
