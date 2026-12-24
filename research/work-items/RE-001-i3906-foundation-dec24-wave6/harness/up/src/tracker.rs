//! TWAP tracker: `advance` for both markets and the methods that share its map code. `start` and `start_spot` are
//! those of wave 5.
use crate::{l1_map::L1Map, time::*};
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
pub struct Running {
    pub user: User,
    pub spec: Spec,
    pub time: u64,
    pub due: Time,
    pub executed_sz: u64,
    pub executed_ntl: u64,
    pub slices: u64,
}
const _: () = {
    use std::mem::offset_of as o;
    assert!(
        o!(Running, spec) == 0
            && o!(Running, time) == 0x28
            && o!(Running, executed_sz) == 0x30
            && o!(Running, executed_ntl) == 0x38
    );
    assert!(
        o!(Running, slices) == 0x40
            && o!(Running, due) == 0x48
            && o!(Running, user) == 0x54
            && size_of::<Running>() == 0x68
    );
};
#[derive(Clone, Copy)]
pub struct SpotRunning {
    pub user: User,
    pub spec: Spec,
    pub time: u64,
    pub due: Time,
    pub executed_sz: u64,
    pub executed_ntl: u64,
    pub slices: u64,
}
pub struct Meta(pub [u64; 11]);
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
}
#[repr(C)]
pub struct Detail {
    pub record: Record,
    pub status: Status,
}
#[repr(C)]
pub struct Row {
    pub detail: Detail,
    pub id: u64,
    pub time: Time,
    pub user: User,
}
#[repr(u64)]
pub enum Event<const N: usize> {
    A(Box<dyn Send>) = 0,
    Twap(Row) = 4,
    Wide([u64; N]) = 5,
}
const _: [(); 0x2b8] = [(); size_of::<Event<86>>()];
#[repr(C)]
pub struct Start<'a, M, const N: usize> {
    pub spec: Spec,
    pub meta: &'a M,
    pub events: &'a mut Vec<Event<N>>,
    pub id: u64,
    pub time: Time,
    pub due: Time,
    pub user: User,
}
/// Stand-ins for the display records 0x2a81a70 and 0x2a81550. They stay in this module: `start` only reads its
/// first copy of the running order after the call when LLVM sees that the callee keeps no reference to it.
#[inline(never)]
pub fn running_record(r: &Running, m: &Meta) -> Record {
    Record {
        limit_px: (r.spec.limit_px != 0).then(|| m.0[r.spec.asset] as f64),
        coin: format!("{}", m.0[1]),
        words: [r.time; 10],
    }
}
#[inline(never)]
pub fn running_spot(r: &SpotRunning, m: &SpotMeta) -> Record {
    Record {
        limit_px: (r.spec.limit_px != 0).then(|| m.0[r.spec.asset] as f64),
        coin: format!("{:x}", m.0[1]),
        words: [r.time; 10],
    }
}

#[inline(never)]
pub fn start(t: &mut Tracker<Running, [u64; 11]>, s: Start<'_, Meta, 86>) {
    let Start {
        user,
        id,
        time,
        due,
        meta,
        events,
        spec,
    } = s;
    let live = Running {
        user,
        spec,
        time: crate::time::ms(time),
        due,
        executed_sz: 0,
        executed_ntl: 0,
        slices: 1,
    };
    let record = running_record(&live, meta);
    events.push(Event::Twap(Row {
        detail: Detail {
            record,
            status: Status::Active,
        },
        id,
        time,
        user,
    }));
    t.queue.push(Reverse(Due(due, user, id)));
    t.live.entry(user).or_default().insert(id, live);
}
#[inline(never)]
pub fn start_spot(t: &mut Tracker<SpotRunning, [u64; 11]>, s: Start<'_, SpotMeta, 88>) {
    let Start {
        user,
        id,
        time,
        due,
        meta,
        events,
        spec,
    } = s;
    let live = SpotRunning {
        user,
        spec,
        time: crate::time::ms(time),
        due,
        executed_sz: 0,
        executed_ntl: 0,
        slices: 1,
    };
    let record = running_spot(&live, meta);
    events.push(Event::Twap(Row {
        detail: Detail {
            record,
            status: Status::Active,
        },
        id,
        time,
        user,
    }));
    t.queue.push(Reverse(Due(due, user, id)));
    t.live.entry(user).or_default().insert(id, live);
}

impl<T, U> Tracker<T, U> {
    /// Books a fill; shape of 0x2d2fa80.
    #[inline(never)]
    pub fn fill(&mut self, user: User, id: u64, sz: u64, now: &Time)
    where
        T: Row13,
    {
        let Some(order) = self.live.entry(user).or_default().get_mut(&id) else {
            return;
        };
        *order.sz() += sz;
        let _ = now;
    }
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
    pub fn count(&self, u: &User) -> usize {
        let a = self.live.get(u).map(|m| m.len()).unwrap_or_default();
        let b = self.waiting.get(u).map(|m| m.len()).unwrap_or_default();
        a.saturating_add(b)
    }
    #[inline(never)]
    pub fn sweep(&mut self, market: u64)
    where
        T: Row13,
    {
        let mut keep = Vec::new();
        while let Some(Reverse(entry @ Due(_, u, k))) = self.queue.pop() {
            if self.live.get_mut(&u).and_then(|m| m.get_mut(&k)).map(|o| o.asset()) == Some(market) {
                self.take(u, k);
            } else {
                keep.push(Reverse(entry));
            }
        }
        for row in keep {
            self.queue.push(row)
        }
    }
}
pub trait Row13 {
    fn sz(&mut self) -> &mut u64;
    fn total(&self) -> u64;
    fn asset(&self) -> u64;
    fn step(&mut self, t: Time);
}
impl Row13 for Running {
    fn sz(&mut self) -> &mut u64 {
        &mut self.executed_sz
    }
    fn total(&self) -> u64 {
        self.spec.sz
    }
    fn asset(&self) -> u64 {
        self.spec.asset as u64
    }
    fn step(&mut self, t: Time) {
        self.slices = self.slices.saturating_add(1);
        self.due = t;
    }
}
impl Row13 for SpotRunning {
    fn sz(&mut self) -> &mut u64 {
        &mut self.executed_sz
    }
    fn total(&self) -> u64 {
        self.spec.sz
    }
    fn asset(&self) -> u64 {
        self.spec.asset as u64
    }
    fn step(&mut self, t: Time) {
        self.slices = self.slices.saturating_add(1);
        self.due = t;
    }
}

#[repr(C)]
pub struct State { pub words: [u64; 12], pub time: Time, pub meta: Meta, pub spot: SpotMeta }
/// `$adv` is 0x2d30830 and 0x2d30eb0. `$fin` stands in for 0x2d32de0 and 0x2d32af0 and is not claimed.
macro_rules! advance { ($adv:ident, $fin:ident, $rec:ident, $run:ident, $meta:ident, $n:literal) => {
    #[inline(never)]
    pub fn $fin(t: &mut Tracker<$run, [u64; 11]>, user: &User, id: u64, status: Status, state: &State, events: &mut Vec<Event<$n>>) {
        if let Some(live) = t.take(*user, id) {
            let record = $rec(&live, &state.$meta);
            events.push(Event::Twap(Row { detail: Detail { record, status }, id, time: state.time, user: *user }));
        }
    }
    #[inline(never)]
    pub fn $adv(t: &mut Tracker<$run, [u64; 11]>, user: &User, id: u64, state: &State, events: &mut Vec<Event<$n>>) {
        let Some(order) = t.live.entry(*user).or_default().get_mut(&id) else { return };
        let mut due = add_seconds(&order.due, 30.);
        if before(&due, state.time) {
            let gap = seconds_since(&state.time, &due);
            let gap = if gap < f64::INFINITY { gap } else { 0. };
            due = add_seconds(&due, clean(clean(gap / 30.).ceil() * 30.));
        }
        order.due = due;
        order.slices = order.slices.saturating_add(1);
        let finished = order.executed_sz >= order.spec.sz
            || order.slices > to_u64(order.spec.seconds / 60.).saturating_mul(2).saturating_add(1);
        if finished {
            $fin(t, user, id, Status::Stopped, state, events);
        } else {
            t.queue.push(Reverse(Due(due, *user, id)));
        }
    }
} }
advance!(advance_perp, finish_perp, running_record, Running, meta, 86);
advance!(advance_spot, finish_spot, running_spot, SpotRunning, spot, 88);
