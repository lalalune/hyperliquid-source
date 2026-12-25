//! TWAP tracker: `advance` for both markets and the methods that share its map code. `start` and `start_spot` are
//! those of wave 5.
use crate::request::*;
use crate::{l1_map::{entry::Entry, L1Map}, time::*};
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
    pub spec: SpotSpec,
    pub time: u64,
    pub due: Time,
    pub executed_sz: u64,
    pub executed_ntl: u64,
    pub slices: u64,
}
#[derive(Clone, Copy)]
pub struct Trig<S> {
    pub user: User,
    pub trigger: (u64, bool),
    pub spec: S,
    pub time: u64,
}
pub type Trigger = Trig<Spec>;
pub type SpotTrigger = Trig<SpotSpec>;
/// The spot order has a type of its own: the two waiting maps do not share code in the node.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct SpotSpec(pub Spec);
impl std::ops::Deref for SpotSpec {
    type Target = Spec;
    #[inline(always)]
    fn deref(&self) -> &Spec { &self.0 }
}
const _: [(); 0x58] = [(); size_of::<Trigger>()];
const _: [(); 0x58] = [(); size_of::<SpotTrigger>()];
pub struct Meta(pub [u64; 11]);
const _: () = { use std::mem::offset_of as o; assert!(o!(Trigger, trigger) == 0 && o!(Trigger, spec) == 0x10 && o!(Trigger, time) == 0x38 && o!(Trigger, user) == 0x40); };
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
    Limited,
}
pub struct Row { pub user: User, pub time: Time, pub record: Record, pub status: Status, pub id: u64 }
const _: () = { use std::mem::offset_of as o; assert!(o!(Row, record) == 0 && o!(Row, status) == 0x78 && o!(Row, id) == 0x90 && o!(Row, time) == 0x98 && o!(Row, user) == 0xa4); };
#[repr(u64)]
pub enum Event<const N: usize> {
    A(Box<dyn Send>) = 0,
    Twap(Row) = 4,
    Wide([u64; N]) = 5,
}
const _: [(); 0x2b8] = [(); size_of::<Event<86>>()];
pub struct Start<'a, S, M, const N: usize> {
    pub user: User,
    pub id: u64,
    pub spec: S,
    pub time: Time,
    pub due: Time,
    pub meta: &'a M,
    pub events: &'a mut Vec<Event<N>>,
}
const _: () = { use std::mem::offset_of as o; type S = Start<'static, Spec, Meta, 86>; assert!(o!(S, spec) == 0 && o!(S, meta) == 0x28 && o!(S, events) == 0x30 && o!(S, id) == 0x38 && o!(S, time) == 0x40 && o!(S, due) == 0x4c && o!(S, user) == 0x58); };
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
pub fn start(t: &mut Tracker<Running, Trigger>, s: Start<'_, Spec, Meta, 86>) {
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
        record, status: Status::Active,
        id,
        time,
        user,
    }));
    t.queue.push(Reverse(Due(due, user, id)));
    t.live.entry(user).or_default().insert(id, live);
}
#[inline(never)]
pub fn start_spot(t: &mut Tracker<SpotRunning, SpotTrigger>, s: Start<'_, SpotSpec, SpotMeta, 88>) {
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
        record, status: Status::Active,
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
    fn waits(&self) -> impl Iterator<Item = usize> + '_ {
        self.waiting.iter().map(|(_, m)| m.len())
    }

    #[inline(never)]
    pub fn busy(&self, n: usize) -> bool { total(self.waits(), n) > 77 }
    #[inline(never)]
    pub fn first(&self) -> Option<&User> {
        let mut rows = self.waiting.iter();
        let a = rows.next()?;
        let b = rows.next()?;
        Some(a.0.max(b.0))
    }
    /// 0x2d2efa0 and 0x2d2f510.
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
pub struct State { pub words: [u64; 9], pub next_id: u64, pub rest: [u64; 2], pub time: Time, pub pad: [u64; 4], pub spot: SpotMeta, pub meta: Meta, pub more: [u64; 208], pub dexes: crate::dex_registry::clearinghouses::Dexes }
const _: () = { use std::mem::offset_of as o; assert!(o!(State, time) == 0x60 && o!(State, spot) == 0x90 && o!(State, dexes) == 0x7c0); };
/// `$adv` is 0x2d30830 and 0x2d30eb0. `$fin` stands in for 0x2d32de0 and 0x2d32af0 and is not claimed.
macro_rules! advance { ($adv:ident, $fin:ident, $rec:ident, $run:ident, $trig:ident, $meta:ident, $n:literal) => {
    #[inline(never)]
    pub fn $fin(t: &mut Tracker<$run, $trig>, user: &User, id: u64, status: Status, state: &State, events: &mut Vec<Event<$n>>) {
        if let Some(live) = t.take(*user, id) {
            let record = $rec(&live, &state.$meta);
            events.push(Event::Twap(Row { record, status, id, time: state.time, user: *user }));
        }
    }
    #[inline(never)]
    pub fn $adv(t: &mut Tracker<$run, $trig>, user: &User, id: u64, state: &State, events: &mut Vec<Event<$n>>) {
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
advance!(advance_perp, finish_perp, running_record, Running, Trigger, meta, 86);
advance!(advance_spot, finish_spot, running_spot, SpotRunning, SpotTrigger, spot, 88);
// Placing a TWAP: 0x2d35a80 (perpetual) and 0x2d36860 (spot).
#[repr(u16)]
pub enum Error {
    First = 0,
    TooManyPerUser = 0xd2,
    TooMany = 0xdd,
    Misc([u128; 6]) = 417,
}
#[inline]
pub fn emit<const N: usize>(events: &mut Vec<Event<N>>, record: Record, status: Status, id: u64, time: Time, user: User) { events.push(Event::Twap(Row { user, time, record, status, id })) }
#[repr(C)]
pub struct Checked<S> {
    pub trigger: Option<(u64, bool)>,
    pub spec: S,
}
#[repr(C)]
pub struct Place<'a, M, const N: usize> {
    pub request: Request,
    pub reference: u64,
    pub meta: &'a M,
    pub state: &'a mut State,
    pub events: &'a mut Vec<Event<N>>,
    pub max: usize,
    pub user: User,
}
const _: [(); 0x98] = [(); size_of::<Place<'static, Meta, 86>>()];
#[repr(C)]
pub struct SpotAll(pub [u64; 2], pub SpotMeta);


/// What differs between the two markets.
pub trait Market<const N: usize>: Sized {
    type Spec: Copy;
    type Run;
    type All;
    type Meta;
    fn meta(all: &Self::All) -> &Self::Meta;
    fn check(r: &Request, user: User, reference: u64, m: &Self::All) -> Result<Checked<Self::Spec>, Error>;
    fn record(t: &Trig<Self::Spec>, m: &Self::Meta) -> Record;
    fn start(t: &mut Tracker<Self::Run, Trig<Self::Spec>>, s: Start<'_, Self::Spec, Self::Meta, N>);
}
pub struct Perp;
pub struct Spot;
impl Market<86> for Perp {
    type Spec = Spec; type Run = Running; type All = Meta; type Meta = Meta;
     fn meta(all: &Meta) -> &Meta { all }
     fn check(r: &Request, user: User, reference: u64, m: &Meta) -> Result<Checked<Spec>, Error> { check_perp(r, user, reference, m) }
     fn record(t: &Trigger, m: &Meta) -> Record { waiting_perp(t, m) }
     fn start(t: &mut Tracker<Running, Trigger>, s: Start<'_, Spec, Meta, 86>) { start(t, s) }
}
impl Market<88> for Spot {
    type Spec = SpotSpec; type Run = SpotRunning; type All = SpotAll; type Meta = SpotMeta;
     fn meta(all: &SpotAll) -> &SpotMeta { &all.1 }
     fn check(r: &Request, user: User, reference: u64, m: &SpotAll) -> Result<Checked<SpotSpec>, Error> { check_spot(r, user, reference, m) }
     fn record(t: &SpotTrigger, m: &SpotMeta) -> Record { waiting_spot(t, m) }
     fn start(t: &mut Tracker<SpotRunning, SpotTrigger>, s: Start<'_, SpotSpec, SpotMeta, 88>) { start_spot(t, s) }
}
#[inline(never)]
pub fn place<M: Market<N>, const N: usize>(t: &mut Tracker<M::Run, Trig<M::Spec>>, p: Place<'_, M::All, N>) -> Result<u64, Error> {
    let Place { user, request, reference, meta: m, state, events, max } = p;
    if t.count(&user) >= 10 {
        return Err(Error::TooManyPerUser);
    }
    if add(t.queue.len(), total(t.waits(), 0)) >= max {
        return Err(Error::TooMany);
    }
    let time = state.time;
    let Checked { trigger, spec } = M::check(&request, user, reference, m)?;
    let id = state.next_id;
    state.next_id = id.saturating_add(1);
    match trigger {
        Some(trigger) => {
            let trigger = Trig { trigger, spec, time: ms(time), user };
            emit(events, M::record(&trigger, M::meta(m)), Status::Waiting, id, time, user);
            t.waiting.entry(user).or_default().insert(id, trigger);
        }
        None => M::start(t, Start { due: add_seconds(&time, 1.), user, id, spec, time, meta: M::meta(m), events }),
    }
    Ok(id)
}

#[inline(never)]
pub fn waiting_perp(t: &Trigger, m: &Meta) -> Record {
    Record { limit_px: (t.trigger.0 != 0).then(|| m.0[t.spec.asset] as f64), coin: format!("{:?}", m.0[1]), words: [t.time; 10] }
}

#[inline(never)]
pub fn waiting_spot(t: &SpotTrigger, m: &SpotMeta) -> Record {
    Record { limit_px: (t.trigger.0 != 0).then(|| m.0[t.spec.asset] as f64), coin: format!("{:o}", m.0[1]), words: [t.time; 10] }
}
/// The second layout of the exchange state: the clearinghouses are 0xb70 bytes further on. Only their place is modelled.
#[repr(C)]
pub struct LongState { pub words: [u64; 12], pub time: Time, pub before: [u8; 0x1330 - 0x60 - size_of::<Time>()], pub dexes: crate::dex_registry::clearinghouses::Dexes }
const _: () = assert!(std::mem::offset_of!(LongState, dexes) == 0x1330);
/// Perpetual orders in the second layout.
pub struct PerpLong;
/// Stands in for 0x5a18190 and is not claimed.
#[inline(never)]
pub fn finish_perp_long(t: &mut Tracker<Running, Trigger>, user: &User, id: u64, status: Status, state: &LongState, events: &mut Vec<Event<86>>) {
    if let Some(live) = t.take(*user, id) {
        let record = running_record(&live, &state.dexes.of(live.spec.asset).0);
        events.push(Event::Twap(Row { record, status, id, time: state.time, user: *user }));
    }
}
