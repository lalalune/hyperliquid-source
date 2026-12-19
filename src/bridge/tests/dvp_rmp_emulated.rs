//! The Bridge2 `dvp` member against the interpreted #115 writer `0x413b940`
//! (`RE-011-i3917-bridge-dvp-rmp`).
//!
//! Each row of `oracle.tsv` is one run of `0x413b940` through `tools/x86_115.py` on the target bytes:
//! a deque (capacity, head, records in logical order), the serializer's struct-map flag and bytes
//! mode, and the MessagePack bytes #115 wrote. The Rust encoder must give the same bytes for every
//! row; the controls below show that the rows tell the modelled choices apart.

use std::collections::VecDeque;

use bridge::dvp::{encode_dvp_msgpack, time_text, DvpRecord};
use bridge::{BridgeTime, EthEventId, Node115BridgeEvent};

const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-dvp-rmp/oracle.tsv");

const EVENTS: [Node115BridgeEvent; 6] = [
    Node115BridgeEvent::Deposit,
    Node115BridgeEvent::InvalidatedWithdrawal,
    Node115BridgeEvent::RequestedWithdrawal,
    Node115BridgeEvent::FinalizedWithdrawal,
    Node115BridgeEvent::FinalizedValidatorSetUpdate,
    Node115BridgeEvent::RequestedValidatorSetUpdateEvent,
];

struct Row {
    name: String,
    cap: usize,
    head: usize,
    named: bool,
    /// Calendar fields the oracle generator packed, for a cross-check of the date text.
    calendar: Vec<(i64, u32, u32)>,
    records: VecDeque<DvpRecord>,
    msgpack: Vec<u8>,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn record(cell: &str) -> ((i64, u32, u32), DvpRecord) {
    let (time, event) = cell.split_once('|').unwrap();
    let (calendar, packed) = time.split_once('=').unwrap();
    let c: Vec<i64> = calendar.split('/').map(|part| part.parse().unwrap()).collect();
    let packed = u32::from_str_radix(packed, 16).unwrap() as i32;
    let e: Vec<&str> = event.split('/').collect();
    let tx_hash: [u8; 32] = hex(e[4]).try_into().unwrap();
    let event = EthEventId {
        block_number: e[0].parse().unwrap(),
        t: e[1].parse().unwrap(),
        event_type: EVENTS[e[2].parse::<usize>().unwrap()],
        log_index: e[3].parse().unwrap(),
        tx_hash,
    };
    ((c[0], c[1] as u32, c[2] as u32), (BridgeTime::new(packed, c[3] as u32, c[4] as u32), event))
}

fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let (calendar, records) = if f[5] == "-" {
            (Vec::new(), VecDeque::new())
        } else {
            f[5].split(',').map(record).unzip()
        };
        rows.push(Row {
            name: f[0].to_string(),
            cap: f[1].parse().unwrap(),
            head: f[2].parse().unwrap(),
            named: f[3] == "1",
            calendar,
            records,
            msgpack: hex(f[7]),
        });
    }
    rows
}

/// Place the records in a deque whose storage wraps like the native one when `head + len > cap`.
fn wrapped(row: &Row) -> VecDeque<DvpRecord> {
    let mut deque = VecDeque::with_capacity(row.cap.max(1));
    if let Some(first) = row.records.front() {
        for _ in 0..row.head {
            deque.push_back(*first);
        }
        for _ in 0..row.head {
            deque.pop_front();
        }
    }
    deque.extend(row.records.iter().copied());
    deque
}

fn encode(records: &VecDeque<DvpRecord>, named: bool) -> Vec<u8> {
    let mut out = Vec::new();
    encode_dvp_msgpack(records, named, &mut out).unwrap();
    out
}

#[test]
fn every_row_matches_interpreted_115_bytes() {
    let rows = rows();
    assert_eq!(rows.len(), 142);
    for row in &rows {
        assert_eq!(encode(&row.records, row.named), row.msgpack, "{}", row.name);
        assert_eq!(encode(&wrapped(row), row.named), row.msgpack, "{} (wrapped storage)", row.name);
    }
    let wrapped_rows = rows.iter().filter(|row| row.head + row.records.len() > row.cap).count();
    assert!(wrapped_rows >= 40, "{wrapped_rows}");
}

#[test]
fn date_text_agrees_with_the_generator_calendar() {
    for row in rows() {
        for ((year, month, day), (time, _)) in row.calendar.iter().zip(&row.records) {
            let text = time_text(time).unwrap();
            let year_text = if (0..=9999).contains(year) { format!("{year:04}") } else { format!("{year:+05}") };
            assert!(text.starts_with(&format!("{year_text}-{month:02}-{day:02}T")), "{text}");
        }
    }
}

#[test]
fn controls_are_told_apart_by_the_oracle() {
    let rows = rows();
    // Physical storage order instead of logical order.
    let physical_differs = rows
        .iter()
        .filter(|row| row.head + row.records.len() > row.cap && row.records.len() > 1)
        .filter(|row| {
            let split = row.cap - row.head;
            let mut physical: VecDeque<DvpRecord> = row.records.iter().skip(split).copied().collect();
            physical.extend(row.records.iter().take(split).copied());
            encode(&physical, row.named) != row.msgpack
        })
        .count();
    assert!(physical_differs >= 30, "{physical_differs}");
    // The other serializer mode for the event id.
    let mode_differs =
        rows.iter().filter(|row| !row.records.is_empty() && encode(&row.records, !row.named) != row.msgpack).count();
    assert_eq!(mode_differs, rows.iter().filter(|row| !row.records.is_empty()).count());
    // A leap-second fraction moves the text into second 60 (matched bytes above), never `:59.1`.
    let leap: Vec<String> = rows
        .iter()
        .flat_map(|row| row.records.iter())
        .filter(|(time, _)| time.nanos >= 1_000_000_000)
        .map(|(time, _)| time_text(time).unwrap())
        .collect();
    assert!(leap.len() >= 3 && leap.iter().all(|text| text.contains(":60")), "{leap:?}");
    // Each wrong count prefix is detected: the header is part of every row.
    for row in rows.iter().filter(|row| row.records.len() >= 16) {
        assert_eq!(row.msgpack[0], 0xdc, "{}", row.name);
    }
    assert!(rows.iter().any(|row| (1..16).contains(&row.records.len()) && row.msgpack[0] == 0x90 | row.records.len() as u8));
    assert!(rows.iter().filter(|row| row.records.is_empty()).all(|row| row.msgpack == [0x90]));
}

#[test]
fn times_outside_the_chrono_domain_have_no_text() {
    let ok = BridgeTime::new((2024 << 13) | (60 << 4) | 1, 0, 0);
    assert_eq!(time_text(&ok).as_deref(), Some("2024-02-29T00:00:00"));
    assert_eq!(time_text(&BridgeTime::new(2024 << 13, 0, 0)), None);
    assert_eq!(time_text(&BridgeTime::new((2023 << 13) | (366 << 4) | 8, 0, 0)), None);
    assert_eq!(time_text(&BridgeTime::new(ok.days_or_signed, 86_400, 0)), None);
    assert_eq!(time_text(&BridgeTime::new(ok.days_or_signed, 0, 2_000_000_000)), None);
    let bad: VecDeque<DvpRecord> = rows().into_iter().find(|row| !row.records.is_empty()).unwrap().records;
    let mut broken = bad.clone();
    broken[0].0 = BridgeTime::new(2024 << 13, 0, 0);
    let mut out = vec![0xaa];
    assert_eq!(encode_dvp_msgpack(&broken, false, &mut out), None);
    assert_eq!(out, [0xaa]);
}
