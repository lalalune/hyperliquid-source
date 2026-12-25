//! RE-010 #3924. Recording path of the arm-21 vote tracker 0x3691520 (0x369189f..0x36920b4) against the
//! interpreted node #115 function.
//!
//! Reads `research/work-items/RE-010-node115-vote-tracker-record/cases.tsv`. Each row was derived by interpreting
//! 0x3691520 of node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in
//! `tools/x86_115.py` from entry to return, with the entry search 0x3cc87b0, the profile lookup 0x3c3f5a0, the
//! address-map searches, the insert and the chrono calls interpreted; the active-signer map 0x4224b30, the weights
//! 0x4224130 and the vote add 0x3f0e460 are stubbed. `l1_vote::tracker_record` must give the same reply, entry
//! count, new entry and finished flag on every row, and must call the stubbed builders the same number of times.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{
        quorum_fraction, tracker_expiry, tracker_record, TrackedVote, TrackerTime, NICHE_BASE,
        O_KIND_FRACTIONS, TRACKER_NOT_ADMITTED, TRACKER_NO_PROFILE, TRACKER_TIME_MAX,
    },
    selection::DispatchError,
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-tracker-record/cases.tsv");

fn voter() -> Address {
    std::array::from_fn(|i| 0x50 + i as u8)
}

fn signer() -> Address {
    std::array::from_fn(|i| 0x90 + i as u8)
}

/// verify.py's addresses: the voter with its first byte replaced, "V" the voter and "S" the signer.
fn members(column: &str) -> BTreeSet<Address> {
    let tokens = column.split_once(':').unwrap().1;
    if tokens == "none" {
        return BTreeSet::new();
    }
    tokens
        .split(',')
        .map(|t| match t {
            "V" => voter(),
            "S" => signer(),
            hex => {
                let mut a = voter();
                a[0] = u8::from_str_radix(hex, 16).unwrap();
                a
            }
        })
        .collect()
}

fn weight_map(set: &BTreeSet<Address>) -> BTreeMap<Address, u64> {
    set.iter().map(|a| (*a, 0x1000 + a[0] as u64)).collect()
}

fn time(text: &str) -> TrackerTime {
    let (days, rest) = text.split_once('+').unwrap();
    let (secs, nanos) = rest.split_once('.').unwrap();
    TrackerTime {
        days: days.parse().unwrap(),
        secs: secs.parse().unwrap(),
        nanos: nanos.parse().unwrap(),
    }
}

type Key = (u64, Vec<u8>);

struct Row {
    name: String,
    word: u64,
    tracked: BTreeMap<Key, TrackedVote>,
    key: Key,
    profile: bool,
    active: BTreeSet<Address>,
    add: bool,
    time: TrackerTime,
    result: String,
    add_called: bool,
    entries: usize,
    new_entry: Option<(f64, TrackerTime)>,
    finished_after: Option<bool>,
    active_calls: u32,
    weights_calls: u32,
}

fn rows() -> Vec<Row> {
    let mut lines = CASES.lines();
    assert_eq!(
        lines.next().unwrap().split('\t').collect::<Vec<_>>(),
        [
            "scenario", "word", "tracker", "keys", "vote", "entry", "finished", "profile", "active", "add",
            "date", "result", "add_call", "entries", "form_after", "new_entry", "finished_after", "drops"
        ]
    );
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 18, "{line}");
            let word = u64::from_str_radix(f[1].trim_start_matches("0x"), 16).unwrap();
            let entry_weights = weight_map(&members(f[5]));
            let finished = f[6] == "1";
            let mut tracked = BTreeMap::new();
            if f[3] != "none" {
                for k in f[3].split(',') {
                    tracked.insert(
                        (NICHE_BASE, k.as_bytes().to_vec()),
                        TrackedVote {
                            weights: entry_weights.clone(),
                            fraction: 0.5,
                            expires: TrackerTime { days: 1, secs: 2, nanos: 3 },
                            finished,
                            signer_fraction: 0.25,
                            round: None,
                        },
                    );
                }
            }
            let text = if f[4] == "-" { vec![] } else { f[4].as_bytes().to_vec() };
            let new_entry = (f[15] != "-").then(|| {
                let fields: BTreeMap<&str, &str> =
                    f[15].split(',').map(|kv| kv.split_once('=').unwrap()).collect();
                assert_eq!(
                    (fields["name"], fields["tracker"], fields["weights"]),
                    ("ok", "ok", "ok"),
                    "{line}"
                );
                (fields["fraction"].parse().unwrap(), time(fields["expiry"]))
            });
            let drops: BTreeMap<&str, &str> = f[17]
                .split(';')
                .skip(1)
                .map(|kv| kv.split_once('=').unwrap())
                .collect();
            Row {
                name: f[0].to_string(),
                word,
                tracked,
                key: (word, text),
                profile: f[7] == "ok",
                active: members(f[8]),
                add: f[9] == "1",
                time: time(f[10]),
                result: f[11].to_string(),
                add_called: match f[12] {
                    "entry" => true,
                    "-" => false,
                    other => panic!("add call {other}"),
                },
                entries: f[13].parse().unwrap(),
                new_entry,
                finished_after: match f[16] {
                    "-" => None,
                    b => Some(b == "1"),
                },
                active_calls: drops["active"].parse().unwrap(),
                weights_calls: drops["weights"].parse().unwrap(),
            }
        })
        .collect()
}

type Model = fn(
    &mut BTreeMap<Key, TrackedVote>,
    Key,
    u64,
    &Address,
    TrackerTime,
    f64,
    &mut dyn FnMut() -> BTreeSet<Address>,
    &mut dyn FnMut(&Address) -> Option<Address>,
    &mut dyn FnMut() -> BTreeMap<Address, u64>,
    &mut dyn FnMut(&mut TrackedVote, &Address) -> bool,
) -> Result<bool, DispatchError>;

/// Disagreements of `m` with the table, as scenario names.
fn disagreements(m: Model) -> Vec<String> {
    let mut bad = vec![];
    for row in rows() {
        let mut tracked = row.tracked.clone();
        let (active_calls, weights_calls, add_calls) = (Cell::new(0), Cell::new(0), Cell::new(0));
        let reply = m(
            &mut tracked,
            row.key.clone(),
            row.word,
            &voter(),
            row.time,
            0.25,
            &mut || {
                active_calls.set(active_calls.get() + 1);
                row.active.clone()
            },
            &mut |v| {
                assert_eq!(*v, voter());
                row.profile.then(signer)
            },
            &mut || {
                weights_calls.set(weights_calls.get() + 1);
                weight_map(&BTreeSet::from([voter(), {
                    let mut a = voter();
                    a[0] = 0x30;
                    a
                }]))
            },
            &mut |_, v| {
                assert_eq!(*v, voter());
                add_calls.set(add_calls.get() + 1);
                row.add
            },
        );
        let result = match reply {
            Ok(b) => format!("ok:{}", b as u8),
            Err(DispatchError::Rejected(w)) => format!("err:{w:#x}"),
            Err(e) => format!("{e:?}"),
        };
        let entry = tracked.get(&row.key);
        let created = (!row.tracked.contains_key(&row.key))
            .then(|| entry.map(|e| (e.fraction, e.expires)))
            .flatten();
        // The interpreter checks the initial tracker at +0x18, its first
        // fraction at +0x38 and both weight keys at +0x48 before returning.
        // The add stub only returns a flag, so the new round stays empty.
        let initialized = row.new_entry.is_none() || entry.is_some_and(|e| {
            let mut other = voter();
            other[0] = 0x30;
            e.round.is_none()
                && e.signer_fraction.to_bits() == 0.25f64.to_bits()
                && e.weights.keys().copied().eq([other, voter()])
        });
        let ok = initialized
            && result == row.result
            && (add_calls.get() == 1) == row.add_called
            && add_calls.get() <= 1
            && tracked.len() == row.entries
            && created.map(|(f, t)| (f.to_bits(), t)) == row.new_entry.map(|(f, t)| (f64::to_bits(f), t))
            && entry.map(|e| e.finished) == row.finished_after
            && active_calls.get() == row.active_calls
            && weights_calls.get() == row.weights_calls;
        if !ok {
            bad.push(row.name.clone());
        }
    }
    bad
}

#[test]
fn tracker_record_matches_interpreted_node() {
    let rows = rows();
    assert_eq!(rows.len(), 80);
    let actual: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        tracker_record(t, k, w, v, time, sf, a, s, ws, add)
    };
    assert_eq!(disagreements(actual), Vec::<String>::new());
    let count = |p: &str| rows.iter().filter(|r| r.result == p).count();
    assert_eq!((count("ok:1"), count("ok:0"), count("err:0x98"), count("err:0x95")), (53, 13, 12, 2));
}

#[test]
fn constants() {
    assert_eq!(quorum_fraction(NICHE_BASE).to_bits(), 0x3FE5_5555_5555_5555);
    assert_eq!(quorum_fraction(0x10), O_KIND_FRACTIONS[8]);
    assert_eq!(quorum_fraction(1 << 63 | 4), 0.2);
    assert_eq!(
        tracker_expiry(TrackerTime { days: TRACKER_TIME_MAX.days - 6, secs: 0, nanos: 0 }),
        TRACKER_TIME_MAX
    );
    assert_eq!((TRACKER_NOT_ADMITTED, TRACKER_NO_PROFILE), (0x98, 0x95));
}

fn wrap(
    f: impl Fn(&mut TrackedVote),
    tracked: &mut BTreeMap<Key, TrackedVote>,
    key: Key,
    r: Result<bool, DispatchError>,
) -> Result<bool, DispatchError> {
    if let Some(e) = tracked.get_mut(&key) {
        f(e);
    }
    r
}

#[test]
fn model_controls_are_detected() {
    // O's dataful kind at 2/3 like the other variants.
    let o_two_thirds: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        let fresh = !t.contains_key(&k);
        let r = tracker_record(t, k.clone(), w, v, time, sf, a, s, ws, add);
        wrap(|e| if fresh && w < NICHE_BASE { e.fraction = 2.0 / 3.0 }, t, k, r)
    };
    // Corrupt only the new record, leaving the reply and finished flag intact.
    let missing_weight: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        let fresh = !t.contains_key(&k);
        let r = tracker_record(t, k.clone(), w, v, time, sf, a, s, ws, add);
        wrap(|e| if fresh { e.weights.remove(v); }, t, k, r)
    };
    let wrong_signer_fraction: Model = |t, k, w, v, time, _, a, s, ws, add| {
        tracker_record(t, k, w, v, time, 1.75, a, s, ws, add)
    };
    // Expiry without saturation at NaiveDateTime::MAX.
    let unsaturated: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        let fresh = !t.contains_key(&k);
        let r = tracker_record(t, k.clone(), w, v, time, sf, a, s, ws, add);
        wrap(|e| if fresh { e.expires = TrackerTime { days: time.days + 7, ..time } }, t, k, r)
    };
    // Profile lookup before the active map: a missing profile then builds no active map.
    let profile_first: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        if !t.contains_key(&k) && s(v).is_none() {
            return Err(DispatchError::Rejected(TRACKER_NO_PROFILE));
        }
        tracker_record(t, k, w, v, time, sf, a, |_: &Address| Some(signer()), ws, add)
    };
    // The voter itself (not its signer) must be active.
    let voter_active: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        let voter = *v;
        tracker_record(t, k, w, v, time, sf, a, |x: &Address| s(x).map(|_| voter), ws, add)
    };
    // A tracked vote also needs the signer in the active map.
    let existing_checks_active: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        if t.contains_key(&k) {
            let active = a();
            if !s(v).is_some_and(|x| active.contains(&x)) {
                return Err(DispatchError::Rejected(TRACKER_NOT_ADMITTED));
            }
        }
        tracker_record(t, k, w, v, time, sf, || BTreeSet::from([signer()]), |_: &Address| Some(signer()), ws, add)
    };
    // A false add clears the finished flag.
    let add_clears: Model = |t, k, w, v, time, sf, a, s, ws, add| {
        let r = tracker_record(t, k.clone(), w, v, time, sf, a, s, ws, add);
        let clear = matches!(r, Ok(false));
        wrap(|e| if clear { e.finished = false }, t, k, r)
    };
    for (name, m) in [
        ("o_two_thirds", o_two_thirds),
        ("missing_weight", missing_weight),
        ("wrong_signer_fraction", wrong_signer_fraction),
        ("unsaturated", unsaturated),
        ("profile_first", profile_first),
        ("voter_active", voter_active),
        ("existing_checks_active", existing_checks_active),
        ("add_clears", add_clears),
    ] {
        assert!(!disagreements(m).is_empty(), "model control {name} is not detected");
    }
}
