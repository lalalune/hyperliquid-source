#![forbid(unsafe_code)]
//! Event writers of the node state.

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

use chrono::{DateTime, NaiveDateTime, Utc};
use node115_base::time::Sample;
use hl_i3908_p02l_l1::{push_entry, Body, Entry, Journal, Mode, Src, TimedEntry};

pub type User = [u8; 20];
pub type Hash = [u8; 32];

/// Ledger event body (0xb0 B) with owned parts.
pub struct LedgerBody {
    pub text: String,
    pub names: Vec<String>,
    pub other: Vec<Vec<String>>,
    pub more: Vec<Vec<String>>,
    pub words: [u64; 10],
}

pub struct Row(pub [u64; 9]);
pub struct OutRow(pub [u64; 4]);

pub enum Event {
    Plain0(f64),
    Plain1(f64),
    Plain2(f64),
    Plain3(f64),
    Balances(L1Map<User, f64>),
    Rows(Vec<OutRow>),
    Ledger(Vec<User>, LedgerBody),
}

pub struct Record {
    pub time: NaiveDateTime,
    pub hash: Hash,
    pub event: Event,
}

/// Open log file (0x258 B from +0x798 in the state).
pub struct Sink {
    pub name: String,
    pub words: [u64; 47],
}

pub struct Market {
    pub name: String,
    pub words: [u64; 41],
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Header {
    pub height: u64,
    pub time: Option<NaiveDateTime>,
}

#[repr(C)]
pub struct State {
    pub pad000: [u64; 243],
    pub sink: Option<Sink>,   // +0x798
    pub journal: Option<Journal>, // +0x928
    pub market: Option<Market>, // +0x9f0
    pub header: Header,       // +0xb50
    pub delay: bool,          // +0xb68
}

impl Sink {
    /// Boundary for `0x51ca4e0`.
    #[inline(never)]
    pub fn send(&mut self, delay: bool, now: &DateTime<Utc>, record: Record, header: &Header) {
        black_box((&self.name, delay, now, header));
        black_box(record);
    }
}

impl Market {
    /// Boundary for `0x50fde50`.
    #[inline(never)]
    pub(crate) fn update(&mut self, time: &NaiveDateTime, rows: std::slice::Iter<'_, Row>, id: u64) {
        assert!(black_box(id) != 0);
        black_box((&self.name, time, rows.as_slice().as_ptr_range(), id));
    }
}

impl State {
    fn log(&mut self, build: impl FnOnce() -> Record) {
        let State { sink, header, delay, .. } = self;
        if let Some(sink) = sink {
            let delay = *delay;
            let now = Utc::now();
            let record = build();
            sink.send(delay, &now, record, &{ *header });
        }
    }
}

/// Target `0x51fb310` (394 B).
#[inline(never)]
pub fn ledger_51fb310(state: &mut State, users: Vec<User>, time: &NaiveDateTime, hash: &Hash, body: LedgerBody) {
    state.log(move || Record { time: *time, hash: *hash, event: Event::Ledger(users, body) });
}

/// Boundary for `0x5960e20`.
#[inline(never)]
pub(crate) fn out_rows(rows: std::vec::IntoIter<Row>, id: u64) -> Vec<OutRow> {
    black_box((rows, id));
    black_box(Vec::new())
}

/// Target `0x51fc8f0` (439 B).
#[inline(never)]
pub fn rows_51fc8f0(state: &mut State, time: &NaiveDateTime, rows: Vec<Row>, id: u64) {
    let all = rows.iter();
    if let Some(market) = &mut state.market {
        market.update(&{ *time }, all, id);
    }
    state.log(move || Record { time: *time, event: Event::Rows(rows.into_iter().map(move |row| map_row(row, id)).collect()), hash: [0; 32] });
}

#[inline(never)]
pub(crate) fn map_row(row: Row, id: u64) -> OutRow {
    black_box(OutRow([row.0[0], row.0[1], row.0[2], id]))
}

/// Ordered map of the node: a sorted deque up to 64 pairs, a B-tree above.
pub enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct L1Map<K, V> {
    store: Store<K, V>,
}

pub enum L1MapIntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for L1MapIntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next(),
            Self::Large(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(it) => it.size_hint(),
            Self::Large(it) => it.size_hint(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1MapIntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        match self.store {
            Store::Small(v) => L1MapIntoIter::Small(v.into_iter()),
            Store::Large(m) => L1MapIntoIter::Large(m.into_iter()),
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    /// Boundary for 0x4d541f0 (RE-001-node115-base-l1map-from-iter).
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        if vec.len() > 64 {
            L1Map { store: Store::Large(vec.into_iter().collect()) }
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            L1Map { store: Store::Small(d) }
        }
    }

}


/// Spot token row (0x158 B); wei decimals at +0x49.
#[repr(C)]
pub struct Token {
    pub head: [u8; 0x49],
    pub wei_decimals: u8,
    pub tail: [u8; 0x10e],
}

/// Spot metadata; tokens Vec at +0x18.
#[repr(C)]
pub struct Spot {
    pub pad: [u64; 3],
    pub tokens: Vec<Token>,
}

const POW10: [f64; 256] = {
    let mut t = [0.0; 256];
    let mut i = 0;
    let mut p = 1.0;
    while i < 23 {
        t[i] = p;
        p *= 10.0;
        i += 1;
    }
    t
};

impl Spot {
    fn wei_to_f64(&self, token: u64, wei: u64) -> f64 {
        wei as f64 / POW10[self.tokens[token as usize].wei_decimals as usize]
    }
}

/// Target 0x51fcab0 (640 B).
#[inline(never)]
pub fn balances_51fcab0(state: &mut State, time: &NaiveDateTime, balances: L1Map<User, Option<u64>>, token: Option<u64>, spot: &Spot) {
    state.log(|| Record {
        time: *time,
        hash: [0; 32],
        event: Event::Balances(
            balances
                .into_iter()
                .map(|(user, wei)| match (token, wei) {
                    (Some(token), Some(wei)) => (user, spot.wei_to_f64(token, wei)),
                    _ => (user, 0.0),
                })
                .collect(),
        ),
    });

}

/// Boundary for 0x51f5970.
#[inline(never)]
pub(crate) fn body_of(src: &Src) -> Body {
    black_box(src);
    black_box(Body::Words([0; 29]))
}

/// Boundary for 0x4e3af20.
#[inline(never)]
pub(crate) fn write(journal: &mut Journal, now: &DateTime<Utc>, entry: &Entry) {
    if black_box((&journal.name, now, entry)).0.is_empty() { panic!("journal") }
}

/// Boundary for 0x4e3c000.
#[inline(never)]
pub(crate) fn write_timed(journal: &mut Journal, time: &Sample, entry: &TimedEntry) {
    if black_box((&journal.name, time, entry)).0.is_empty() { panic!("journal") }
}

fn stamp(now: Sample, delay: bool) -> Sample {
    if delay { now + 0.1 } else { now }
}

fn send_timed(journal: &mut Journal, entry: Entry, height: u64, block_time: &NaiveDateTime, delay: bool) {
    let block_time = *block_time;
    let time = stamp(Sample(Utc::now().naive_utc()), delay);
    let entry = TimedEntry { entry, height, stamp: time, block_time };
    write_timed(journal, &time, &entry);
}

/// Target 0x51fcd30 (917 B).
#[inline(never)]
pub fn journal_51fcd30(state: &mut State, user: &User, id: u64, hash: &Hash, src: &Src) {
    let State { journal, header, delay, .. } = state;
    if let Some(journal) = journal {
        let delay = *delay;
        let now = Utc::now();
        let entry = Entry { body: body_of(src), user: *user, id, hash: *hash };
        match &mut journal.mode {
            Mode::Direct => write(journal, &now, &entry),
            Mode::Buffer(entries) => push_entry(entries, entry),
            Mode::Timed => {
                let height = header.height;
                let time = header.time;
                if let Some(block_time) = time {
                    send_timed(journal, entry, height, &block_time, delay);
                }
            }
        }
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(ledger_51fb310 as fn(&mut State, Vec<User>, &NaiveDateTime, &Hash, LedgerBody));
    black_box(rows_51fc8f0 as fn(&mut State, &NaiveDateTime, Vec<Row>, u64));
    black_box(balances_51fcab0 as fn(&mut State, &NaiveDateTime, L1Map<User, Option<u64>>, Option<u64>, &Spot));
    black_box(journal_51fcd30 as fn(&mut State, &User, u64, &Hash, &Src));
}
