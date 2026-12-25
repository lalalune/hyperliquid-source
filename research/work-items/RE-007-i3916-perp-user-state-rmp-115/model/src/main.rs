//! RE-007 #3916 (project-authored, MIT). The rows of `user_states.user_to_state`
//! written with derived `Serialize` and rmp-serde 1.3.0, compared with the bytes
//! node #115 writes for the same states (`vectors.tsv` of this packet).
//!
//! Only what the vectors hold is typed: the positions and the daily volumes of
//! a row are always empty there, so `NoRows` stands in for both collections.
use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use serde::{Serialize, Serializer};

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Stand-in for a collection that is empty in every vector.
#[derive(Serialize, Default, PartialEq)]
struct NoRows([(); 0]);

#[derive(Serialize, Default, PartialEq)]
struct PositionMap {
    #[serde(rename = "p", skip_serializing_if = "is_default")]
    perp_to_position: NoRows,
    #[serde(rename = "n", skip_serializing_if = "is_default")]
    n_open_positions: usize,
}

#[derive(Serialize, Default, PartialEq)]
struct ScaledAndRawVlm {
    #[serde(skip_serializing_if = "is_default")]
    s: u64,
    #[serde(skip_serializing_if = "is_default")]
    r: u64,
}

#[derive(Serialize)]
#[allow(non_snake_case)]
struct PerpUserState {
    #[serde(skip_serializing_if = "is_default")]
    u: i64,
    #[serde(skip_serializing_if = "is_default")]
    p: PositionMap,
    #[serde(skip_serializing_if = "is_default")]
    D: NoRows,
    /// #115 leaves the field out when it equals 1970-01-01T00:00:00, which is
    /// `NaiveDateTime::default()`.
    #[serde(skip_serializing_if = "is_default")]
    l: NaiveDateTime,
    #[serde(skip_serializing_if = "is_default")]
    S: ScaledAndRawVlm,
    #[serde(skip_serializing_if = "is_default")]
    r: u64,
}

struct User([u8; 20]);

impl Serialize for User {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = String::from("0x");
        for byte in self.0 {
            text.push_str(&format!("{byte:02x}"));
        }
        serializer.serialize_str(&text)
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn row(cell: &str) -> (User, PerpUserState) {
    let parts: Vec<_> = cell.split(':').collect();
    let [who, u, n, year, ordinal, seconds, fraction, s, raw, r] = parts[..] else {
        panic!("row {cell}");
    };
    let date = NaiveDate::from_yo_opt(year.parse().unwrap(), ordinal.parse().unwrap()).unwrap();
    let time = NaiveTime::from_num_seconds_from_midnight_opt(
        seconds.parse().unwrap(),
        fraction.parse().unwrap(),
    )
    .unwrap();
    let state = PerpUserState {
        u: u.parse().unwrap(),
        p: PositionMap {
            perp_to_position: NoRows([]),
            n_open_positions: n.parse().unwrap(),
        },
        D: NoRows([]),
        l: date.and_time(time),
        S: ScaledAndRawVlm {
            s: s.parse().unwrap(),
            r: raw.parse().unwrap(),
        },
        r: r.parse().unwrap(),
    };
    (User(hex(who).try_into().unwrap()), state)
}

fn main() {
    let path = std::env::args().nth(1).expect("vectors.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let (mut states, mut rows_seen) = (0, 0);
    for line in text.lines() {
        let cells: Vec<_> = line.split('\t').collect();
        let [label, rows, plain, named] = cells[..] else {
            panic!("line {line}");
        };
        let rows: Vec<_> = if rows == "-" {
            Vec::new()
        } else {
            rows.split(';').map(row).collect()
        };
        let mut out = Vec::new();
        rows.serialize(&mut rmp_serde::Serializer::new(&mut out))
            .unwrap();
        assert_eq!(out, hex(plain), "{label}: without names");
        let mut out = Vec::new();
        rows.serialize(&mut rmp_serde::Serializer::new(&mut out).with_struct_map())
            .unwrap();
        assert_eq!(out, hex(named), "{label}: with names");
        states += 1;
        rows_seen += rows.len();
    }
    assert_eq!(NaiveDateTime::default().to_string(), "1970-01-01 00:00:00");
    println!("derived Serialize, rmp-serde 1.3.0: {states} states, {rows_seen} rows, bytes equal without and with names");
}
