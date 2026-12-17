//! Replay the 35 observations retained by the #115 QC emulation packet.
use node115_consensus::voting::certified::{observe, Index, Store};
use std::collections::VecDeque;

type Hash = [u8; 32];

#[derive(Debug, PartialEq)]
enum Call {
    Insert(u64, Hash),
    Conflict(u64, Hash, Hash),
}

struct Recorder(Index, Vec<Call>);

impl Store for Recorder {
    fn index(&self) -> &Index {
        &self.0
    }

    fn insert(&mut self, round: u64, hash: Hash) {
        self.1.push(Call::Insert(round, hash));
    }

    fn conflict(&mut self, round: &u64, incoming: &Hash, existing: &Hash) {
        self.1.push(Call::Conflict(*round, *incoming, *existing));
    }
}

fn hash(s: &str) -> Hash {
    assert_eq!(s.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

fn index(layout: &str, data: &str) -> Index {
    let rows = data.split(',').filter(|s| *s != "-").map(|entry| {
        let (round, value) = entry.split_once('=').unwrap();
        (round.parse::<u64>().unwrap(), hash(value))
    });
    if layout.starts_with("tree:") {
        return Index::Tree(rows.collect());
    }
    let (cap, head) = layout
        .strip_prefix("flat:cap=")
        .unwrap()
        .split_once(",head=")
        .unwrap();
    let (cap, head) = (cap.parse().unwrap(), head.parse().unwrap());
    let mut ring = VecDeque::with_capacity(cap);
    for _ in 0..head {
        ring.push_back((0, [0; 32]));
        ring.pop_front();
    }
    for row in rows {
        ring.push_back(row);
    }
    assert_eq!(ring.capacity(), cap);
    assert_eq!(ring.as_slices().0.len(), ring.len().min(cap - head));
    Index::Ring(ring)
}

#[test]
fn recorded_certified_hash_calls() {
    let vectors =
        include_str!("../../../research/work-items/RE-008-node115-qc-consume-emulation/record.tsv");
    let mut counts = [0; 3];
    for line in vectors.lines().skip(1) {
        let [id, layout, rows, key, value, outcome, existing]: [&str; 7] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let mut store = Recorder(index(layout, rows), vec![]);
        let round = key.parse().unwrap();
        let incoming = hash(value);
        observe(&mut store, round, incoming);
        let (bucket, calls) = match outcome {
            "equal" => (0, vec![]),
            "miss" => (1, vec![Call::Insert(round, incoming)]),
            "conflict" => (2, vec![Call::Conflict(round, incoming, hash(existing))]),
            _ => panic!("{id}"),
        };
        counts[bucket] += 1;
        assert_eq!(store.1, calls, "{id}");
    }
    assert_eq!(counts, [10, 15, 10]);
}

#[test]
fn every_conflicting_byte_keeps_the_first_hash() {
    let initial = [0x53; 32];
    let mut store = Recorder(Index::Tree([(u64::MAX, initial)].into()), vec![]);
    for i in 0..32 {
        let mut changed = initial;
        changed[i] ^= 0x80;
        observe(&mut store, u64::MAX, changed);
        observe(&mut store, u64::MAX, initial);
        assert_eq!(store.1, [Call::Conflict(u64::MAX, changed, initial)]);
        store.1.clear();
    }
}

#[test]
fn out_of_range_search_hit_follows_miss_path() {
    struct BadIndex(Recorder);
    impl Store for BadIndex {
        fn index(&self) -> &Index {
            self.0.index()
        }

        fn search(rows: &VecDeque<(u64, Hash)>, _: &mut u64) -> Result<usize, usize> {
            Ok(rows.len())
        }

        fn insert(&mut self, round: u64, hash: Hash) {
            self.0.insert(round, hash);
        }

        fn conflict(&mut self, _: &u64, _: &Hash, _: &Hash) {
            panic!("invalid search result used as a row");
        }
    }
    let ring = Index::Ring(VecDeque::from([(1, [1; 32])]));
    let mut store = BadIndex(Recorder(ring, vec![]));
    observe(&mut store, 2, [2; 32]);
    let BadIndex(Recorder(_, calls)) = store;
    assert_eq!(calls, [Call::Insert(2, [2; 32])]);
}
