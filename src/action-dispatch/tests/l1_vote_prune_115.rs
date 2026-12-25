//! RE-010 #3924. `VoteTracker::prune` against the interpreted retain of node #115 (0x3cea030 with its compact arm
//! 0x4550620 and its map arm 0x3877970). Rows: research/work-items/RE-010-node115-l1-vote-block/prune.tsv.
use action_dispatch::l1_vote::{TrackedVote, TrackerTime, VoteTracker};
use std::collections::BTreeMap;

const PRUNE: &str = include_str!("../../../research/work-items/RE-010-node115-l1-vote-block/prune.tsv");

fn time(text: &str) -> TrackerTime {
    let (days, rest) = text.split_once('+').unwrap();
    let (secs, nanos) = rest.split_once('.').unwrap();
    TrackerTime { days: days.parse().unwrap(), secs: secs.parse().unwrap(), nanos: nanos.parse().unwrap() }
}

fn list(text: &str) -> Vec<usize> {
    if text == "-" { vec![] } else { text.split(',').map(|n| n.parse().unwrap()).collect() }
}

/// Rows that `prune` gets wrong.
fn disagreements(prune: impl Fn(&mut VoteTracker<usize>, TrackerTime)) -> usize {
    let mut wrong = 0;
    for line in PRUNE.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let entries = if f[4] == "-" { vec![] } else { f[4].split(',').collect() };
        let tracked: BTreeMap<_, _> = entries.iter().enumerate().map(|(i, entry)| {
            let (expires, done) = entry.split_once('/').unwrap();
            let vote = TrackedVote {
                weights: BTreeMap::new(),
                fraction: 0.5,
                expires: time(expires),
                finished: done == "1",
                signer_fraction: 0.0,
                round: None,
            };
            (i, vote)
        }).collect();
        let mut tracker = VoteTracker { tracked, ..Default::default() };
        prune(&mut tracker, time(f[2]));
        let kept: Vec<_> = tracker.tracked.into_keys().collect();
        let dropped: Vec<_> = (0..entries.len()).filter(|i| !kept.contains(i)).collect();
        let mut target = list(f[6]);
        target.sort();
        wrong += usize::from(kept != list(f[5]) || dropped != target);
    }
    wrong
}

#[test]
fn prune_matches_the_interpreted_retain() {
    assert!(PRUNE.lines().count() > 100);
    assert_eq!(disagreements(|tracker, now| tracker.prune(now)), 0);
}

#[test]
fn controls_are_detected() {
    let at = |t: TrackerTime| (t.days, t.secs, t.nanos);
    let controls: [&dyn Fn(&mut VoteTracker<usize>, TrackerTime); 4] = [
        &|_, _| (),
        // The expiry itself counts.
        &|t, now| t.tracked.retain(|_, v| at(now) < at(v.expires)),
        // No day of grace, and one for all.
        &|t, now| t.tracked.retain(|_, v| at(now) <= at(v.expires)),
        &|t, now| t.tracked.retain(|_, v| at(now) < (v.expires.days + 1, v.expires.secs, v.expires.nanos)),
    ];
    for (i, control) in controls.iter().enumerate() {
        assert!(disagreements(control) > 0, "control {i}");
    }
}
