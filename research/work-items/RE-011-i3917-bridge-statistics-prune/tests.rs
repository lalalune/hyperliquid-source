use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};

struct Step {
    time: Time,
    event: Event,
    voters: Option<BTreeSet<Address>>,
}

thread_local! {
    /// What the two outer steps return, in order.
    static STEPS: RefCell<VecDeque<Step>> = const { RefCell::new(VecDeque::new()) };
}

#[unsafe(no_mangle)]
fn next_expired(queue: *mut u64, horizon: *const u64, now: *const u64) -> Option<(Time, Event)> {
    assert_eq!(unsafe { (*queue, *horizon, *now) }, (11, 12, 13));
    STEPS.with_borrow(|steps| steps.front().map(|step| (step.time, step.event)))
}

#[unsafe(no_mangle)]
fn agreed_voters(votes: *mut u64, event: *const Event, active: *const BTreeSet<Address>,
                 caller: &'static Location<'static>) -> Option<BTreeSet<Address>> {
    assert_eq!(unsafe { *votes }, 10);
    assert!(!unsafe { &*active }.is_empty() && caller.file().ends_with("probe.rs"));
    let step = STEPS.with_borrow_mut(|steps| steps.pop_front()).unwrap();
    assert_eq!(unsafe { *event }, step.event);
    step.voters
}

fn address(n: u8) -> Address {
    Address([n; 20])
}

fn set(range: impl IntoIterator<Item = u8>) -> BTreeSet<Address> {
    range.into_iter().map(address).collect()
}

fn time(seconds: u32) -> Time {
    Time { date: NonZeroI32::new(20_000).unwrap(), seconds, nanos: 7 }
}

fn bridge() -> Bridge {
    Bridge {
        head: [0; 3],
        votes: [10; 9],
        queue: [11; 36],
        stats: SmallMap::Ring(VecDeque::new()),
        gap: [0; 4],
        horizon: [12; 3],
        last: time(0),
    }
}

fn context(pending: &[(u8, u64)]) -> Context<0x29b> {
    let validators = pending
        .iter()
        .map(|&(n, pending)| (address(n), Validator { pending, ..Validator::default() }))
        .collect();
    Context { head: [0; 0x29b], validators }
}

fn run(bridge: &mut Bridge, context: &mut Context<0x29b>, active: &BTreeSet<Address>,
       steps: Vec<(u32, Option<BTreeSet<Address>>)>) {
    STEPS.set(steps.into_iter().enumerate().map(|(i, (seconds, voters))| {
        Step { time: time(seconds), event: Event { key: [i as u64; 7], kind: Kind::B }, voters }
    }).collect());
    prune_first(bridge, &13, &active, context);
    assert!(STEPS.with_borrow(|steps| steps.is_empty()));
}

fn stats(bridge: &mut Bridge, n: u8) -> Stats {
    *bridge.stats.entry(address(n)).or_default()
}

#[test]
fn layout() {
    assert_eq!([offset_of!(Bridge, votes), offset_of!(Bridge, queue), offset_of!(Bridge, stats)], [0x18, 0x60, 0x180]);
    assert_eq!([offset_of!(Bridge, horizon), offset_of!(Bridge, last)], [0x1c0, 0x1d8]);
    assert_eq!(offset_of!(Context<0x29b>, validators), 0x14d8);
    assert_eq!(offset_of!(Context<0x12d>, validators), 0x968);
    assert_eq!((size_of::<Event>(), size_of::<Stats>(), size_of::<Option<(Time, Event)>>()), (64, 32, 80));
}

#[test]
fn records_votes_and_misses() {
    let (mut bridge, mut context, active) = (bridge(), context(&[(1, 9), (2, 1), (3, 4)]), set([1, 2, 3]));
    run(&mut bridge, &mut context, &active, vec![(5, Some(set([1, 2, 8]))), (6, Some(set([1])))]);
    let pending: Vec<u64> = context.validators.values().map(|v| v.pending).collect();
    assert_eq!(pending, [5, 0, 4]);
    assert_eq!(stats(&mut bridge, 1), Stats { voted: 2, events: 2, missing_since: None });
    assert_eq!(stats(&mut bridge, 2), Stats { voted: 1, events: 2, missing_since: Some(time(6)) });
    // The first miss stays.
    assert_eq!(stats(&mut bridge, 3), Stats { voted: 0, events: 2, missing_since: Some(time(5)) });
    assert_eq!(bridge.last, time(6));
    // A vote ends the absence.
    run(&mut bridge, &mut context, &active, vec![(7, Some(set([3])))]);
    assert_eq!(stats(&mut bridge, 3), Stats { voted: 1, events: 3, missing_since: None });
}

#[test]
fn event_without_agreement_only_moves_the_time() {
    let (mut bridge, mut context) = (bridge(), context(&[(1, 9)]));
    run(&mut bridge, &mut context, &set([1]), vec![(5, None)]);
    assert_eq!((bridge.last, context.validators[&address(1)].pending), (time(5), 9));
    assert!(matches!(&bridge.stats, SmallMap::Ring(rows) if rows.is_empty()));
}

#[test]
fn counters_stay_at_the_maximum() {
    let (mut bridge, mut context) = (bridge(), context(&[]));
    *bridge.stats.entry(address(1)).or_default() = Stats { voted: u64::MAX, events: u64::MAX, missing_since: None };
    run(&mut bridge, &mut context, &set([1]), vec![(5, Some(set([1])))]);
    assert_eq!(stats(&mut bridge, 1), Stats { voted: u64::MAX, events: u64::MAX, missing_since: None });
}

#[test]
fn forgets_validators_that_left_in_both_forms() {
    for count in [10, 64, 65, 200] {
        let (mut bridge, mut context) = (bridge(), context(&[]));
        run(&mut bridge, &mut context, &set(0..count), vec![(5, Some(set(0..count / 2)))]);
        assert_eq!(matches!(bridge.stats, SmallMap::Tree(_)), count > 64);
        run(&mut bridge, &mut context, &set(5..count), vec![]);
        let rows: Vec<Address> = match &bridge.stats {
            SmallMap::Ring(rows) => rows.iter().map(|(key, _)| *key).collect(),
            SmallMap::Tree(tree) => tree.keys().copied().collect(),
        };
        assert!(rows.into_iter().eq(set(5..count)));
        assert_eq!(stats(&mut bridge, count - 1).missing_since, Some(time(5)));
    }
}
