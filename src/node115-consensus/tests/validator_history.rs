use node115_consensus::proposer::{
    history::{History, Window, lookup},
    history_warning_limit,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

enum Index {
    Missing,
    Ring(VecDeque<(u64, u64)>),
    Tree(BTreeMap<u64, u64>),
}

struct Snapshots(u64, Index);
impl History<u64> for Snapshots {
    fn base(&self) -> u64 {
        self.0
    }

    fn through(&self, round: u64) -> Window<'_, u64> {
        match &self.1 {
            Index::Missing => Window::Empty,
            Index::Tree(map) => Window::Tree(map.range(..=round)),
            Index::Ring(rows) => {
                Window::Ring(rows.range(..rows.partition_point(|(key, _)| *key <= round)))
            }
        }
    }
}

fn hex(field: &str) -> u64 {
    u64::from_str_radix(field, 16).unwrap()
}

fn index(field: &str) -> Index {
    let (kind, items) = field.split_once('=').unwrap();
    let rows = items
        .split(',')
        .filter(|v| !v.is_empty())
        .map(|v| (hex(v), hex(v)));
    if kind == "T" {
        return Index::Tree(rows.collect());
    }
    let (cap, head) = kind.strip_prefix('R').unwrap().split_once('.').unwrap();
    let mut ring = VecDeque::with_capacity(cap.parse().unwrap());
    for _ in 0..head.parse::<usize>().unwrap() {
        ring.push_back((u64::MAX, 0));
        ring.pop_front();
    }
    for row in rows {
        ring.push_back(row);
    }
    Index::Ring(ring)
}

#[test]
fn stake_predecessors_and_warning_counter() {
    let corpus = include_str!(
        "../../../research/work-items/RE-008-node115-nested-certificate-decision/cases-provider.tsv"
    );
    let mut cases = 0;
    for line in corpus.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let data = Snapshots(hex(f[3]), index(f[2]));
        let counter = AtomicU64::new(hex(f[5]));
        let round = hex(f[6]);
        let mut warned = None;
        let result = lookup(
            || round,
            data.0,
            || hex(f[4]),
            &counter,
            |limit| warned = Some(limit),
            || &data,
            |r| r,
        );
        let expected = if f[7] == "-" {
            Err(round)
        } else {
            Ok(hex(f[7]))
        };
        assert_eq!(result.copied(), expected, "{}", f[0]);
        assert_eq!(counter.load(Relaxed), hex(f[8]), "{}", f[0]);
        assert_eq!(
            warned,
            (f[5] != f[8]).then(|| history_warning_limit(data.0, hex(f[4]))),
            "{}",
            f[0]
        );
        cases += 1;
    }
    assert_eq!(cases, 522);
}

#[test]
fn jail_query_uses_its_own_base_after_warning() {
    let counter = AtomicU64::new(u64::MAX);
    let history = Snapshots(3000, Index::Tree([(1, 99), (3000, 42), (3001, 88)].into()));
    let value = lookup(
        || 2000,
        0,
        || 0,
        &counter,
        |limit| {
            assert_eq!(limit, 2000);
            assert_eq!(counter.load(Relaxed), 0);
        },
        || &history,
        |r| r,
    );
    assert_eq!(value, Ok(&42));
    let absent = Snapshots(3000, Index::Missing);
    assert_eq!(
        lookup(|| 1999, 0, || 0, &counter, |_| panic!(), || &absent, |r| r),
        Err(1999)
    );
    assert_eq!(counter.load(Relaxed), 0);
}
