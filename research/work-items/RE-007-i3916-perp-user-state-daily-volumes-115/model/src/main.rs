//! RE-007 #3916 (project-authored, MIT). The daily volumes of a
//! `user_to_state` row written with derived `Serialize` and rmp-serde 1.3.0,
//! compared with the bytes node #115 writes for the same rows (`vectors.tsv`
//! of this packet).
//!
//! Only what the vectors hold is typed. Fields `p`, `l` and `S` of the row are
//! at their defaults in every vector and are left out of the type here.
use chrono::NaiveDate;
use serde::Serialize;

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Serialize)]
struct AddCrossVlm {
    #[serde(skip_serializing_if = "is_default")]
    a: u64,
    #[serde(skip_serializing_if = "is_default")]
    c: u64,
}

#[derive(Serialize)]
#[allow(non_snake_case)]
struct PerpUserState {
    #[serde(skip_serializing_if = "is_default")]
    u: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    D: Vec<(NaiveDate, AddCrossVlm)>,
    #[serde(skip_serializing_if = "is_default")]
    r: u64,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn day(cell: &str) -> (NaiveDate, AddCrossVlm) {
    let parts: Vec<_> = cell.split(',').collect();
    let [year, ordinal, a, c] = parts[..] else {
        panic!("day {cell}");
    };
    let date = NaiveDate::from_yo_opt(year.parse().unwrap(), ordinal.parse().unwrap()).unwrap();
    let volumes = AddCrossVlm {
        a: a.parse().unwrap(),
        c: c.parse().unwrap(),
    };
    (date, volumes)
}

fn main() {
    let path = std::env::args().nth(1).expect("vectors.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let (mut states, mut days, mut trees) = (0, 0, 0);
    for line in text.lines() {
        let cells: Vec<_> = line.split('\t').collect();
        let [label, state, plain, named] = cells[..] else {
            panic!("line {line}");
        };
        let parts: Vec<_> = state.split(':').collect();
        // Head and spare say where the ring lies in memory; they do not change the bytes.
        let [u, kind, _head, _spare, r, rows] = parts[..] else {
            panic!("state {state}");
        };
        let mut rows: Vec<_> = if rows == "-" {
            Vec::new()
        } else {
            rows.split(';').map(day).collect()
        };
        days += rows.len();
        if kind == "tree" {
            // The fixture lays a tree's leaf in date order; a ring is written as its rows lie.
            rows.sort_by_key(|(date, _)| *date);
            trees += 1;
        }
        let value = PerpUserState {
            u: u.parse().unwrap(),
            D: rows,
            r: r.parse().unwrap(),
        };
        let mut out = Vec::new();
        value
            .serialize(&mut rmp_serde::Serializer::new(&mut out))
            .unwrap();
        assert_eq!(out, hex(plain), "{label}: without names");
        let mut out = Vec::new();
        value
            .serialize(&mut rmp_serde::Serializer::new(&mut out).with_struct_map())
            .unwrap();
        assert_eq!(out, hex(named), "{label}: with names");
        states += 1;
    }
    println!("derived Serialize, rmp-serde 1.3.0: {states} states ({trees} trees), {days} days, bytes equal without and with names");
}
