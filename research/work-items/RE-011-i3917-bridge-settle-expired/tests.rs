use super::*;
use std::mem::{offset_of, size_of};

// What the step calls out to. The bodies follow what the node's own functions do.

#[unsafe(no_mangle)]
fn stats_retain(stats: &mut AllStats, active: &Users) {
    stats.retain(|address| active.contains(address));
}

#[unsafe(no_mangle)]
fn votes_remove(votes: &mut EventVotes, event: &Event) -> Option<Votes> {
    votes.remove(event)
}

#[unsafe(no_mangle)]
fn stats_entry<'a>(stats: &'a mut AllStats, address: Address) -> Entry<'a, Address, Stats> {
    stats.entry(address)
}

#[unsafe(no_mangle)]
fn stats_or_default<'a>(entry: Entry<'a, Address, Stats>) -> &'a mut Stats {
    entry.or_default()
}

#[unsafe(no_mangle)]
fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::from_secs_f64(seconds)
}

/// Only within one day. A later moment counts as past the end of the calendar.
#[unsafe(no_mangle)]
fn time_checked_add(time: Time, seconds: i64, nanos: u32) -> Option<Time> {
    let total = time.nanos + nanos;
    let seconds = i64::from(time.seconds) + seconds + i64::from(total / 1_000_000_000);
    (seconds < 86_400).then(|| Time { seconds: seconds as u32, nanos: total % 1_000_000_000, ..time })
}

fn address(n: u8) -> Address {
    Address([n; 20])
}

fn set(range: impl IntoIterator<Item = u8>) -> Users {
    range.into_iter().map(address).collect()
}

fn time(seconds: u32) -> Time {
    Time { date: NonZeroI32::new(20_000).unwrap(), seconds, nanos: 7 }
}

fn event(n: u64) -> Event {
    Event { a: n, b: 0, hash: [0; 32], c: 0, kind: Kind::B }
}

fn claim() -> Claim {
    Claim { user: address(99), amount: 5 }
}

fn votes(voters: Users, large: bool) -> Votes {
    let users = if large {
        L1Map::Large(voters.into_iter().map(|user| (user, ())).collect())
    } else {
        L1Map::Small(voters.into_iter().map(|user| (user, ())).collect())
    };
    let row = (claim(), Voters { info: [0; 4], users });
    let by_claim = if large { L1Map::Large([row].into()) } else { L1Map::Small([row].into()) };
    Votes { agreed: Ok(claim()), by_claim }
}

/// Events in order, each queued at its second with a delay of ten seconds.
fn bridge(events: Vec<(u32, Option<Votes>)>) -> Bridge {
    let (mut queue, mut rows) = (VecDeque::new(), VecDeque::new());
    for (n, (seconds, votes)) in events.into_iter().enumerate() {
        queue.push_back((time(seconds), event(n as u64)));
        rows.extend(votes.map(|votes| (event(n as u64), votes)));
    }
    Bridge {
        head: [0; 3],
        votes: Tracker { head: [0; 3], votes: L1Map::Small(rows), tail: 0, threshold: 0.5 },
        queue,
        gap: [0; 32],
        stats: L1Map::new(),
        gap2: [0; 4],
        delay: 10.0,
        gap3: [0; 2],
        last: time(0),
    }
}

fn context(pending: &[(u8, u64)]) -> Context<0x12d> {
    let validators =
        pending.iter().map(|&(n, pending)| (address(n), Validator { pending, ..Validator::default() })).collect();
    Context { head: [0; 0x12d], validators }
}

fn stats(bridge: &mut Bridge, n: u8) -> Stats {
    *bridge.stats.entry(address(n)).or_default()
}

#[test]
fn layout() {
    assert_eq!([offset_of!(Bridge, votes), offset_of!(Bridge, queue), offset_of!(Bridge, stats)], [0x18, 0x60, 0x180]);
    assert_eq!([offset_of!(Bridge, delay), offset_of!(Bridge, last)], [0x1c0, 0x1d8]);
    assert_eq!([offset_of!(Tracker, votes), offset_of!(Tracker, threshold)], [0x18, 0x40]);
    assert_eq!(offset_of!(Context<0x12d>, validators), 0x968);
    assert_eq!((size_of::<Event>(), size_of::<Stats>(), size_of::<Option<(Time, Event)>>()), (64, 32, 80));
}

#[test]
fn records_votes_and_misses_in_both_forms() {
    for large in [false, true] {
        let mut bridge = bridge(vec![(5, Some(votes(set([1, 2, 8]), large))), (6, Some(votes(set([1]), large)))]);
        let mut context = context(&[(1, 9), (2, 1), (3, 4)]);
        step_address()(&mut bridge, &time(16), &&set([1, 2, 3]), &mut context);
        let pending: Vec<u64> = context.validators.values().map(|v| v.pending).collect();
        assert_eq!(pending, [5, 0, 4]);
        assert_eq!(stats(&mut bridge, 1), Stats { voted: 2, events: 2, missing_since: None });
        assert_eq!(stats(&mut bridge, 2), Stats { voted: 1, events: 2, missing_since: Some(time(6)) });
        // The first miss stays.
        assert_eq!(stats(&mut bridge, 3), Stats { voted: 0, events: 2, missing_since: Some(time(5)) });
        assert_eq!(bridge.last, time(6));
        assert!(bridge.queue.is_empty());
        assert!(bridge.votes.votes.iter().next().is_none());
    }
}

#[test]
fn waits_for_the_delay() {
    let all = || Some(votes(set([1]), false));
    let mut bridge = bridge(vec![(5, all()), (6, all())]);
    let mut context = context(&[(1, 9)]);
    step_address()(&mut bridge, &time(14), &&set([1]), &mut context);
    assert_eq!((bridge.queue.len(), bridge.last), (2, time(0)));
    // The moment itself is late enough.
    step_address()(&mut bridge, &time(15), &&set([1]), &mut context);
    assert_eq!((bridge.queue.len(), bridge.last), (1, time(5)));
    assert_eq!(stats(&mut bridge, 1).events, 1);
}

#[test]
fn delay_past_the_calendar_never_ends() {
    let mut bridge = bridge(vec![(5, None)]);
    bridge.delay = 1e9;
    step_address()(&mut bridge, &time(86_399), &&set([1]), &mut context(&[]));
    assert_eq!(bridge.queue.len(), 1);
    step_address()(&mut bridge, &Time::MAX, &&set([1]), &mut context(&[]));
    assert!(bridge.queue.is_empty());
}

#[test]
fn event_without_agreement_only_moves_the_time() {
    let split = Votes { agreed: Err(()), ..votes(set([1]), false) };
    let mut bridge = bridge(vec![(5, Some(split)), (6, None)]);
    let mut context = context(&[(1, 9)]);
    step_address()(&mut bridge, &time(16), &&set([1]), &mut context);
    assert_eq!((bridge.last, context.validators[&address(1)].pending), (time(6), 9));
    assert!(bridge.stats.iter().next().is_none());
}

#[test]
fn counters_stay_at_the_maximum() {
    let mut bridge = bridge(vec![(5, Some(votes(set([1]), false)))]);
    *bridge.stats.entry(address(1)).or_default() = Stats { voted: u64::MAX, events: u64::MAX, missing_since: None };
    step_address()(&mut bridge, &time(16), &&set([1]), &mut context(&[]));
    assert_eq!(stats(&mut bridge, 1), Stats { voted: u64::MAX, events: u64::MAX, missing_since: None });
}

#[test]
fn forgets_validators_that_left_in_both_forms() {
    for count in [10, 64, 65, 200] {
        let mut bridge = bridge(vec![(5, Some(votes(set(0..count / 2), true)))]);
        step_address()(&mut bridge, &time(15), &&set(0..count), &mut context(&[]));
        assert_eq!(matches!(bridge.stats, L1Map::Large(_)), count > 64);
        step_address()(&mut bridge, &time(15), &&set(5..count), &mut context(&[]));
        assert!(bridge.stats.keys().copied().eq(set(5..count)));
        assert_eq!(stats(&mut bridge, count - 1).missing_since, Some(time(5)));
    }
}

#[test]
fn lists_missing_validators_up_to_the_threshold() {
    let mut bridge = bridge(vec![]);
    let missing = |bridge: &Bridge, voted| votes::missing(&bridge.votes, &voted, &&set(0..4));
    assert_eq!(missing(&bridge, set([0, 1])), Some(vec![address(2), address(3)]));
    assert_eq!(missing(&bridge, set([0, 1, 2])), None);
    bridge.votes.threshold = 0.0;
    assert_eq!(missing(&bridge, set([])), None);
}
