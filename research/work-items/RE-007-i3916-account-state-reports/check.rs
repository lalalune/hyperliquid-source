//! End-to-end checks on synthetic account reports. No node or network is involved.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::*;
use reply::{account_response as account, grouped};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    hint::black_box,
    io::{self, Write},
    mem::{offset_of, size_of},
    path::Path,
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {}

const SIZES: [usize; 19] = [
    0, 1, 2, 3, 7, 8, 10, 11, 12, 13, 24, 32, 63, 64, 127, 128, 137, 255, 256,
];

fn stamp(i: usize) -> NaiveDateTime {
    let (y, m, d, h, min, s, ns) = match i % 4 {
        0 => (1970, 1, 1, 0, 0, 0, 0),
        1 => (2024, 2, 29, 7, 8, 9, 10_203_000),
        2 => (2016, 12, 31, 23, 59, 59, 1_999_999_999),
        _ => (10000, 1, 1, 0, 0, 0, 1),
    };
    NaiveDate::from_ymd_opt(y, m, d)
        .unwrap()
        .and_hms_nano_opt(h, min, s, ns)
        .unwrap()
}

fn amount(i: usize) -> Amount {
    let values = [
        0.0,
        -0.0,
        0.125,
        -12.5,
        1e-12,
        -2.5e-11,
        1.25e-10,
        0.123456789123,
        9999.5,
        -17.625,
        1024.0001,
    ];
    Amount(values[i % values.len()])
}

fn margin(i: usize) -> Margin {
    Margin {
        account_value: amount(i),
        total_ntl_pos: amount(i + 1),
        total_raw_usd: amount(i + 2),
        total_margin_used: amount(i + 3),
    }
}

fn position(i: usize) -> Asset {
    let coin = match i % 6 {
        0 => String::new(),
        1 => "A/B".into(),
        2 => "Δ尾🦀".into(),
        3 => "q\"\\\n\t\0".into(),
        4 => "a".repeat(129),
        _ => (0u8..32).map(char::from).collect(),
    };
    let value = [0u32, 1, 42, u32::MAX][i % 4];
    let leverage = if i % 2 == 0 {
        Leverage::Cross { value }
    } else {
        Leverage::Isolated {
            value,
            raw_usd: amount(i + 1),
        }
    };
    FAssetPosition::OneWay(Position {
        coin,
        leverage,
        szi: amount(i),
        entry_px: (i % 3 != 0).then(|| amount(i + 2)),
        position_value: amount(i + 3),
        unrealized_pnl: amount(i + 4),
        return_on_equity: amount(i + 5),
        liquidation_px: (i % 4 != 0).then(|| amount(i + 6)),
        margin_used: amount(i + 7),
        max_leverage: i as u8,
        cum_funding: Funding {
            all_time: amount(i + 8),
            since_open: amount(i + 9),
            since_change: amount(i + 10),
        },
    })
}

fn key(i: usize) -> [u8; 20] {
    match i {
        0 | 255 => [i as u8; 20],
        _ => std::array::from_fn(|k| (i + 17 * k) as u8),
    }
}

fn state(i: usize) -> State {
    State {
        margin_summary: margin(i),
        cross_margin_summary: margin(i + 4),
        cross_maintenance_margin_used: amount(i + 8),
        withdrawable: amount(i + 9),
        time: Millis(i as u64 * 0x0101_0101_0101_0101),
        asset_positions: Assets((i..i + i % 4).map(position).collect()),
    }
}

fn diff(i: usize) -> Change<'static> {
    Change::Diff(Address(key(i)), state(i))
}
fn pair(i: usize) -> (Indexed, State) {
    (Indexed(key(i)), state(i))
}

fn response(st: &State) -> account::Response {
    let a = &st.margin_summary;
    let b = &st.cross_margin_summary;
    let rows = st
        .asset_positions
        .0
        .iter()
        .map(|FAssetPosition::OneWay(p)| {
            let (tag, divisor, raw) = match p.leverage {
                Leverage::Cross { value } => (0, value, 0.0),
                Leverage::Isolated { value, raw_usd } => (1, value, raw_usd.0),
            };
            grouped::Grouped {
                candidate: p.liquidation_px.map(|x| x.0),
                response: grouped::Response {
                    range: p.max_leverage,
                    asset: grouped::Asset {
                        name: p.coin.as_bytes().to_vec(),
                    },
                    numbers: grouped::Numbers {
                        values: [
                            raw,
                            p.szi.0,
                            p.position_value.0,
                            p.unrealized_pnl.0,
                            p.return_on_equity.0,
                            p.margin_used.0,
                            p.cum_funding.all_time.0,
                            p.cum_funding.since_open.0,
                            p.cum_funding.since_change.0,
                        ],
                        entry_price: p.entry_px.map(|x| x.0),
                        tag,
                        divisor,
                    },
                },
            }
        })
        .collect();
    account::Response {
        positions: account::Positions { rows },
        values: [
            a.account_value.0,
            a.total_ntl_pos.0,
            a.total_raw_usd.0,
            a.total_margin_used.0,
            b.account_value.0,
            b.total_ntl_pos.0,
            b.total_raw_usd.0,
            b.total_margin_used.0,
            st.cross_maintenance_margin_used.0,
            st.withdrawable.0,
        ],
        milliseconds: st.time.0,
    }
}

fn sink(name: &str) -> Liner {
    assert!(!Path::new(name).exists());
    Liner::new(name.to_owned())
}
fn emit(l: &mut Liner, i: usize, entries: &[Change<'_>]) {
    report_at(l, &stamp(1), &(Stamp(stamp(i)), Batch(entries)));
}

#[test]
fn layout() {
    assert_eq!(size_of::<Row>(), 32);
    assert_eq!(offset_of!(Row, 1), 16);
    assert_eq!(size_of::<Change>(), 136);
    assert_eq!(size_of::<(Indexed, State)>(), 136);
    // A snapshot ring stores the address first. Change::Diff carries the
    // same two values in the opposite physical order to use State's niche.
    assert_eq!(offset_of!((Indexed, State), 0), 0);
    assert_eq!(offset_of!((Indexed, State), 1), 24);
    assert_eq!(size_of::<Asset>(), 144);
    assert_eq!(size_of::<Position>(), 144);
    assert_eq!(size_of::<State>(), 112);
    assert_eq!(
        [
            offset_of!(State, asset_positions),
            offset_of!(State, margin_summary),
            offset_of!(State, cross_margin_summary),
            offset_of!(State, cross_maintenance_margin_used),
            offset_of!(State, withdrawable),
            offset_of!(State, time)
        ],
        [0, 24, 56, 88, 96, 104]
    );
    assert_eq!(
        [
            offset_of!(Position, entry_px),
            offset_of!(Position, liquidation_px),
            offset_of!(Position, coin),
            offset_of!(Position, leverage),
            offset_of!(Position, szi),
            offset_of!(Position, position_value),
            offset_of!(Position, unrealized_pnl),
            offset_of!(Position, return_on_equity),
            offset_of!(Position, margin_used),
            offset_of!(Position, cum_funding),
            offset_of!(Position, max_leverage)
        ],
        [0, 16, 32, 56, 72, 80, 88, 96, 104, 112, 136]
    );
    let entry = diff(4);
    let at = &entry as *const _ as usize;
    let Change::Diff(k, st) = &entry else {
        panic!()
    };
    assert_eq!(
        [k as *const _ as usize - at, st as *const _ as usize - at],
        [112, 0]
    );
    let map = L1Map::Tree(BTreeMap::new());
    let entry = Change::Snapshot(&map);
    let Change::Snapshot(address) = &entry else {
        panic!()
    };
    assert_eq!(
        address as *const _ as usize - &entry as *const _ as usize,
        8
    );
    assert_eq!(size_of::<Iter<Indexed, State>>(), 72);
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

fn same(actual: &[u8], name: &str) {
    let expected = fs::read(format!("{name}.bin")).unwrap();
    let at = actual.iter().zip(&expected).position(|(a, b)| a != b);
    assert_eq!(at, None, "first mismatch in {name}");
    assert_eq!(actual.len(), expected.len(), "{name} length");
}

#[test]
fn compare_project_reply_writers() {
    let mut from_reply = Vec::new();
    let mut from_state = Vec::new();
    for i in 0..256 {
        let value = state(i);
        reply::position_json::write_json(&mut from_reply, &response(&value)).unwrap();
        from_reply.push(b'\n');
        serde_json::to_writer(&mut from_state, &value).unwrap();
        from_state.push(b'\n');
    }
    same(&from_reply, "states");
    same(&from_state, "states");
}

#[test]
fn changes_and_repetitions() {
    let mut l = sink("diffs.jsonl");
    emit(&mut l, 0, &[]);
    for i in 0..256 {
        emit(&mut l, i, &[diff(i)]);
    }
    emit(&mut l, 1, &[diff(255), diff(1), diff(1), diff(0)]);
    let batch: Vec<_> = (0..256).map(diff).collect();
    emit(&mut l, 2, &batch);
    drop(l);
    same(&fs::read("diffs.jsonl").unwrap(), "diffs");
}

fn ring(n: usize) -> L1Map<Indexed, State> {
    let mut q = VecDeque::with_capacity(n);
    let head = n.div_ceil(2);
    let offset = q.capacity() - head;
    for _ in 0..offset {
        q.push_back(pair(0));
    }
    q.extend((0..head).map(pair));
    q.drain(..offset);
    q.extend((head..n).map(pair));
    if n > 1 {
        let (a, b) = q.as_slices();
        assert_eq!((a.len(), b.len()), (head, n - head));
    }
    L1Map::Ring(q)
}

#[test]
fn snapshots_and_mixed_batches() {
    let mut wrapped = sink("ring.jsonl");
    let mut ordered = sink("tree.jsonl");
    for (i, n) in SIZES.into_iter().enumerate() {
        let tree = L1Map::Tree((0..n).rev().map(pair).collect());
        let deque = ring(n);
        for (map, out) in [(&deque, &mut wrapped), (&tree, &mut ordered)] {
            assert!(map.iter().map(|p| p.0 .0).eq((0..n).map(key)));
            let snap = || Change::Snapshot(map);
            emit(out, i, &[snap()]);
            emit(out, i + 1, &[diff(255), snap(), diff(0)]);
            emit(out, i + 2, &[snap(), diff(1), snap()]);
            assert_eq!(map.iter().count(), n);
        }
    }
    drop((wrapped, ordered));
    same(&fs::read("ring.jsonl").unwrap(), "snapshots");
    same(&fs::read("tree.jsonl").unwrap(), "snapshots");
}

struct Partial {
    buf: Vec<u8>,
    remaining: usize,
}
impl Write for Partial {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 && !data.is_empty() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let n = self.remaining.min(data.len()).min(5);
        self.buf.extend_from_slice(&data[..n]);
        self.remaining -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn prefixes(i: usize, changes: &[Change<'_>], line: &[u8]) -> usize {
    let row = (Stamp(stamp(i)), Batch(changes));
    for n in 0..=line.len() + 1 {
        let mut out = Partial {
            buf: Vec::new(),
            remaining: n,
        };
        let result = serde_json::to_writer(&mut out, &row);
        assert_eq!(result.is_ok(), n + 1 >= line.len());
        if let Err(e) = result {
            assert!(e.is_io());
        } else {
            assert_eq!(out.write_all(b"\n").is_ok(), n >= line.len());
        }
        assert_eq!(out.buf, &line[..n.min(line.len())]);
    }
    line.len() + 2
}

#[test]
fn short_writes() {
    let changes = fs::read("diffs.bin").unwrap();
    let snapshots = fs::read("snapshots.bin").unwrap();
    let d: Vec<_> = changes.split_inclusive(|b| *b == b'\n').collect();
    let s: Vec<_> = snapshots.split_inclusive(|b| *b == b'\n').collect();
    let mut count = prefixes(0, &[], d[0]);
    for i in 0..4 {
        count += prefixes(i, &[diff(i)], d[i + 1]);
    }
    for i in 0..3 {
        let map = ring(SIZES[i]);
        count += prefixes(i, &[Change::Snapshot(&map)], s[3 * i]);
    }
    let tree = L1Map::Tree((0..2).map(pair).collect());
    count += prefixes(3, &[diff(255), Change::Snapshot(&tree), diff(0)], s[7]);
    println!("limits including exact fit and success {count}");
}

#[test]
fn rolling_time_is_separate() {
    let mut w = Writer {
        prefix: "date".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: stamp(0),
        hour: None,
        flushed: false,
    };
    let changes = [diff(3)];
    let row = (Stamp(stamp(3)), Batch(&changes));
    report(&mut w, stamp(1), &row);
    assert_eq!(w.last, stamp(0));
    assert!(!Path::new("date").exists());
    w.liner = Some(sink("old"));
    report(&mut w, stamp(1), &row);
    assert_eq!(w.last, stamp(1));
    assert_eq!(w.date, stamp(1).date());
    drop(w);
    let data = fs::read("diffs.bin").unwrap();
    let expected = data.split_inclusive(|b| *b == b'\n').nth(4).unwrap();
    assert_eq!(fs::read("date/2024-02-29").unwrap(), expected);
}

#[test]
fn all_short_batches() {
    let mut out = sink("patterns.jsonl");
    let snapshot = ring(2);
    let mut count = 0;
    for n in 0..=4 {
        for bits in 0..1usize << n {
            let mut batch = Vec::new();
            for i in (0..n).rev() {
                batch.push(if bits & (1 << i) == 0 {
                    Change::Snapshot(&snapshot)
                } else {
                    diff(3)
                });
            }
            emit(&mut out, n + bits, &batch);
            count += 1;
        }
    }
    drop(out);
    assert_eq!(count, 31);
    same(&fs::read("patterns.jsonl").unwrap(), "patterns");
}
