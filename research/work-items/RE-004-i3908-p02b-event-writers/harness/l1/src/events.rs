#![forbid(unsafe_code)]
//! Event writers of the node state.

use std::hint::black_box;

use chrono::{DateTime, NaiveDateTime, Utc};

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
    Plain4(f64),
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
    pub pad928: [u64; 25],
    pub market: Option<Market>, // +0x9f0
    pub header: Header,       // +0xb50
    pub delay: bool,          // +0xb68
}

impl Sink {
    /// Boundary for `0x51ca4e0`.
    #[inline(never)]
    pub(crate) fn send(&mut self, delay: bool, now: &DateTime<Utc>, record: Record, header: &Header) {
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

#[inline(never)]
pub fn anchor() {
    black_box(ledger_51fb310 as fn(&mut State, Vec<User>, &NaiveDateTime, &Hash, LedgerBody));
    black_box(rows_51fc8f0 as fn(&mut State, &NaiveDateTime, Vec<Row>, u64));
}
