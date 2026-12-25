//! node/src/consensus/execution_state.rs: the step that reads the execution state and sends it on.
use super::locks::*;
use super::{Entry, Places, Snapshot, State, channel::Sender, view::{entries, last, view}};
use bl::{Address, Chain, L1Map};
use env::*;
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::Instant;
/// The consensus state behind a reference.
pub struct Validators<'a>(pub &'a State);
pub enum Role { Validator(Address), Other }
#[repr(C)]
pub struct Publisher {
    time: Histogram,
    role: Role,
    ticker: Ticker,
    computed: Arc<Timed<Firewall>>,
    firewall: Arc<Timed<Firewall>>,
    sender: Sender<Snapshot>,
    placed: Arc<Watch<Places>>,
    first: u64,
    second: u64,
}
pub fn refresh(due: bool, firewall: &Arc<Timed<Firewall>>, state: &Validators, me: Address) -> Computed {
    if due { firewall.maybe_update(None); }
    let mode = state.0.chain;
    let peers = peers(mode, &state.0.signers, &Some(me));
    compute(peers, mode, &firewall.data, due)
}
/// The entries that each peer has for one viewer, copied. Its second caller is dead: the compiler sees two callers and keeps the
/// function until the link step drops that one, and only then inlines it.
fn seen(state: &State, viewer: &Address) -> L1Map<Address, Entry> {
    entries(state, *viewer).into_iter().map(|(peer, entry)| (peer, *entry)).collect()
}
/// Scaffolding: the dead second caller. Which one #115 has is not known.
pub fn unused(state: &State, viewer: &Address) -> L1Map<Address, Entry> { seen(state, viewer) }
impl Validators<'_> {
    /// 0x2af6580 is a second copy. History newer than `since` (rounds of the removed sets, rounds of the epochs), newest first.
    fn snapshot(&self, since: &Option<(u64, u64)>, peer: &Option<Address>) -> Snapshot {
        let state = self.0;
        let signers = &state.signers;
        let mut removed = Vec::new();
        for (&round, set) in state.removed.iter().rev() {
            if let Some((first, _)) = since && round <= *first { break; }
            removed.push((round, set.iter().copied().collect()));
        }
        let mut epochs = Vec::new();
        for (round, epoch) in state.epochs.iter().rev() {
            if let Some((_, first)) = since && round <= first { break; }
            if epoch.stakes.rows.is_empty() { continue; }
            epochs.push((*round, node::project(state.chain, epoch, signers)));
        }
        let current = state.current.iter().copied().collect();
        let peers = peer.map(|peer| seen(state, &peer));
        Snapshot { round: state.round, removed, epochs, current, peers, view: view(self) }
    }
}
impl Publisher {
    #[inline(never)]
    pub fn publish(&mut self, state: &Validators) {
        let start = Instant::now();
        let ticker = &mut self.ticker;
        let me = match self.role {
            Role::Validator(me) => {
                let due = ticker.due(&now());
                let computed = refresh(due, &self.firewall, state, me);
                let current = &*self.computed;
                if current.differs(&computed, None) { current.replace(computed, None); }
                Some(me)
            }
            Role::Other => None,
        };
        let update = state.snapshot(&Some((self.first, self.second)), &me);
        if let Some(round) = last(&update.removed) { self.first = round; }
        if let Some(round) = last(&update.epochs) { self.second = round; }
        let placed = &state.0.placed;
        let places = ManuallyDrop::into_inner(ManuallyDrop::new(placed.places()));
        self.placed.send(places);
        self.sender.send(update);
        let elapsed = start.elapsed().as_secs_f64();
        self.time.observe_one(if elapsed.is_finite() { elapsed } else { 0.0 });
    }
}
/// Scaffolding: a second caller of the stand-ins, so that they stay separate functions, as in #115.
pub fn others(publisher: &Publisher, state: &Validators) {
    let kind = black_box(7);
    scope(&publisher.computed.stats, || (), Some(&kind));
    publisher.firewall.maybe_update(Some(&kind));
    let computed = compute(peers(Chain::B, &state.0.signers, &None), Chain::B, &publisher.firewall.data, false);
    if publisher.computed.differs(&computed, Some(&kind)) { publisher.computed.replace(computed, Some(&kind)); }
    publisher.placed.send(Places::empty());
}
crate::bulk::steps! { s0 s1 s2 s3 s4 }
