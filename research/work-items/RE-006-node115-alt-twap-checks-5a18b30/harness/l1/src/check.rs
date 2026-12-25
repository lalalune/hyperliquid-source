//! 0x5a18b30, 0x5a197e0 (perpetual), 0x5a1a490 and 0x5a1b0a0 (spot): triggers and price limits of all TWAPs. MIT.
use crate::{l1_map::L1Map, time::*, tracker::*};
pub struct Marks(pub [u64; 8]);
#[inline]
fn crossed(px: u64, trigger: (u64, bool)) -> bool { if trigger.1 { px >= trigger.0 } else { px <= trigger.0 } }
/// The limit no longer allows the price.
#[inline]
fn outside(limit: u64, px: u64, sell: bool) -> bool { limit != 0 && (limit == px || (limit < px) != sell) }
#[inline(never)]
pub fn perp_px(d: &crate::dex_registry::clearinghouses::Dexes, asset: usize, marks: &Marks) -> u64 { d.of(asset).1[asset % 7] ^ marks.0[1] }
/// What differs between the two markets.
pub trait Side<const N: usize>: Sized {
    type Spec: Copy; type Run: Copy; type Meta;
    /// The exchange state. Its fields sit at other offsets in the second layout.
    type State;
    fn run(r: &Self::Run) -> &Self::Spec;
    fn asset(s: &Self::Spec) -> usize;
    fn limit(s: &Self::Spec) -> u64; fn sell(s: &Self::Spec) -> bool;
    fn px(state: &Self::State, asset: usize, marks: &Marks) -> u64;
    fn view(state: &Self::State, asset: usize) -> &Self::Meta;
    fn finish(t: &mut Tracker<Self::Run, Trig<Self::Spec>>, user: User, id: u64, status: Status, state: &Self::State, events: &mut Vec<Event<N>>);
    fn start(t: &mut Tracker<Self::Run, Trig<Self::Spec>>, s: Start<'_, Self::Spec, Self::Meta, N>);
}
impl Side<86> for Perp {
    type Spec = Spec; type Run = Running; type Meta = Meta; type State = State;
    fn run(r: &Running) -> &Spec { &r.spec }
    fn asset(s: &Spec) -> usize { s.asset }
    fn limit(s: &Spec) -> u64 { s.limit_px }
    fn sell(s: &Spec) -> bool { s.is_buy }
    fn px(state: &State, asset: usize, marks: &Marks) -> u64 { perp_px(&state.dexes, asset, marks) }
    fn view(state: &State, asset: usize) -> &Meta { &state.dexes.of(asset).0 }
    fn finish(t: &mut Tracker<Running, Trigger>, user: User, id: u64, status: Status, state: &State, events: &mut Vec<Event<86>>) { finish_perp(t, &user, id, status, state, events) }
    fn start(t: &mut Tracker<Running, Trigger>, s: Start<'_, Spec, Meta, 86>) { start(t, s) }
}
impl Side<86> for PerpLong {
    type Spec = Spec; type Run = Running; type Meta = Meta; type State = LongState;
    fn run(r: &Running) -> &Spec { &r.spec }
    fn asset(s: &Spec) -> usize { s.asset }
    fn limit(s: &Spec) -> u64 { s.limit_px }
    fn sell(s: &Spec) -> bool { s.is_buy }
    fn px(state: &LongState, asset: usize, marks: &Marks) -> u64 { perp_px(&state.dexes, asset, marks) }
    fn view(state: &LongState, asset: usize) -> &Meta { &state.dexes.of(asset).0 }
    fn finish(t: &mut Tracker<Running, Trigger>, user: User, id: u64, status: Status, state: &LongState, events: &mut Vec<Event<86>>) { finish_perp_long(t, &user, id, status, state, events) }
    fn start(t: &mut Tracker<Running, Trigger>, s: Start<'_, Spec, Meta, 86>) { start(t, s) }
}
impl Side<88> for Spot {
    type Spec = SpotSpec; type Run = SpotRunning; type Meta = SpotMeta; type State = State;
    fn run(r: &SpotRunning) -> &SpotSpec { &r.spec }
    fn asset(s: &SpotSpec) -> usize { s.asset }
    fn limit(s: &SpotSpec) -> u64 { s.limit_px }
    fn sell(s: &SpotSpec) -> bool { s.is_buy }
    fn px(state: &State, asset: usize, marks: &Marks) -> u64 { base::spot_px(&state.pad[2], asset, marks.0.as_ptr() as usize) }
    fn view(state: &State, _: usize) -> &SpotMeta { &state.spot }
    fn finish(t: &mut Tracker<SpotRunning, SpotTrigger>, user: User, id: u64, status: Status, state: &State, events: &mut Vec<Event<88>>) { finish_spot(t, &user, id, status, state, events) }
    fn start(t: &mut Tracker<SpotRunning, SpotTrigger>, s: Start<'_, SpotSpec, SpotMeta, 88>) { start_spot(t, s) }
}
/// Orders of one user that reached their trigger.
fn waiting_of<M: Side<N>, const N: usize>(user: User, orders: &L1Map<u64, Trig<M::Spec>>, prices: &mut L1Map<usize, u64>, marks: &Marks, state: &M::State, ended: &mut Vec<(User, u64)>, started: &mut Vec<(User, u64)>) {
    for (id, order) in orders.iter() {
        let id = *id;
        let asset = M::asset(&order.spec);
        let px = *unsafe { prices.entry(asset).or_insert_with(|| M::px(state, asset, marks)) };
        if !crossed(px, order.trigger) { continue }
        let (limit, sell) = (M::limit(&order.spec), M::sell(&order.spec));
        if outside(limit, px, sell) { ended.push((user, id)) } else { started.push((user, id)) }
    }
}

/// Running orders of one user whose price left the limit.
fn live_of<M: Side<N>, const N: usize>(user: User, orders: &L1Map<u64, M::Run>, prices: &mut L1Map<usize, u64>, marks: &Marks, state: &M::State, ended: &mut Vec<(User, u64)>) {
    for (id, order) in orders.iter() {
        let id = *id;
        let asset = M::asset(M::run(order));
        let limit = M::limit(M::run(order));
        if limit == 0 { continue }
        let sell = M::sell(M::run(order));
        let px = *unsafe { prices.entry(asset).or_insert_with(|| M::px(state, asset, marks)) };
        if limit == px || (limit < px) != sell { ended.push((user, id)) }
    }
}

/// Starts one waiting order.
#[inline]
fn begin<M: Side<N>, const N: usize>(t: &mut Tracker<M::Run, Trig<M::Spec>>, user: User, id: u64, time: &Time, state: &M::State, events: &mut Vec<Event<N>>) {
    let Some(order) = t.unwait(&user, id) else { return };
    let Trig { user, spec, .. } = order;
    M::start(t, Start { user, id, spec, time: *time, due: *time, meta: M::view(state, M::asset(&spec)), events });
}

/// The check of all orders of one market.
#[inline(never)]
pub fn check<M: Side<N>, const N: usize>(t: &mut Tracker<M::Run, Trig<M::Spec>>, time: &Time, marks: &Marks, state: &M::State, events: &mut Vec<Event<N>>) {
    let mut ended: Vec<(User, u64)> = Vec::new();
    let mut started: Vec<(User, u64)> = Vec::new();
    let mut prices: L1Map<usize, u64> = L1Map::default();
    for (user, orders) in &t.waiting { let user = *user; waiting_of::<M, N>(user, orders, &mut prices, marks, state, &mut ended, &mut started) }
    for (user, orders) in &t.live { let user = *user; live_of::<M, N>(user, orders, &mut prices, marks, state, &mut ended) }
    for (user, id) in ended { M::finish(t, user, id, Status::Limited, state, events) }
    for (user, id) in started { begin::<M, N>(t, user, id, time, state, events) }
}
#[inline(never)]
pub fn check_perp_triggers() -> usize { check::<Perp, 86> as fn(&mut _, &_, &_, &_, &mut _) as usize }
#[inline(never)]
pub fn check_long_perp_triggers() -> usize { check::<PerpLong, 86> as fn(&mut _, &_, &_, &_, &mut _) as usize }
#[inline(never)]
pub fn check_spot_triggers() -> usize { check::<Spot, 88> as fn(&mut _, &_, &_, &_, &mut _) as usize }
