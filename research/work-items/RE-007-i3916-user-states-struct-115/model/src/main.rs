//! RE-007 #3916 (project-authored, MIT). The six fields of `user_states`
//! written with derived `Serialize` and rmp-serde 1.3.0, compared with the
//! bytes node #115 writes for the same states (`vectors.tsv` of this packet).
//!
//! Only what the vectors hold is typed. Vectors whose tracker holds resting
//! orders are skipped here: the tracker's rows are compared by
//! `src/exchange/tests/perp_rest_index_bytes_115.rs`. In a user row the
//! positions, daily volumes and field `l` are at their defaults.
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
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

#[derive(Serialize, Default, PartialEq)]
struct PositionCount {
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
    p: PositionCount,
    #[serde(skip_serializing_if = "is_default")]
    S: ScaledAndRawVlm,
    #[serde(skip_serializing_if = "is_default")]
    r: u64,
}

/// The tracker without users, the only one compared here.
#[derive(Serialize)]
struct OpenOrderTracker {
    user_to_data: [(); 0],
}

#[derive(Serialize)]
struct UserStates {
    user_to_state: Vec<(User, PerpUserState)>,
    users_with_positions: BTreeSet<User>,
    check_all_users_for_liquidatables: bool,
    asset_to_oi_szi: Vec<(u64, i64)>,
    open_order_tracker: OpenOrderTracker,
    ar: BTreeSet<User>,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn user(text: &str) -> User {
    User(hex(text).try_into().unwrap())
}

fn set(cell: &str) -> BTreeSet<User> {
    if cell == "-" {
        return BTreeSet::new();
    }
    cell.split(',').map(user).collect()
}

fn row(cell: &str) -> (User, PerpUserState) {
    let parts: Vec<_> = cell.split(':').collect();
    let [who, u, n, year, ordinal, seconds, fraction, s, raw, r] = parts[..] else {
        panic!("row {cell}");
    };
    assert_eq!([year, ordinal, seconds, fraction], ["1970", "1", "0", "0"]);
    let state = PerpUserState {
        u: u.parse().unwrap(),
        p: PositionCount {
            n_open_positions: n.parse().unwrap(),
        },
        S: ScaledAndRawVlm {
            s: s.parse().unwrap(),
            r: raw.parse().unwrap(),
        },
        r: r.parse().unwrap(),
    };
    (user(who), state)
}

fn main() {
    let path = std::env::args().nth(1).expect("vectors.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let (mut states, mut skipped) = (0, 0);
    for line in text.lines() {
        let cells: Vec<_> = line.split('\t').collect();
        let [label, state, plain, named, _, _] = cells[..] else {
            panic!("line {line}");
        };
        let parts: Vec<_> = state.split('|').collect();
        // Head and spare say where a ring lies in memory; they do not change the bytes.
        let [rows, holders, flag, form, _head, _spare, pairs, tracker, ar] = parts[..] else {
            panic!("state {state}");
        };
        if tracker == "rested" {
            skipped += 1;
            continue;
        }
        let mut interest: Vec<(u64, i64)> = if pairs == "-" {
            Vec::new()
        } else {
            pairs
                .split(',')
                .map(|pair| {
                    let (asset, size) = pair.split_once(':').unwrap();
                    (asset.parse().unwrap(), size.parse().unwrap())
                })
                .collect()
        };
        if form == "tree" {
            // The fixture lays a tree's leaf in asset order; a ring is written as its rows lie.
            interest.sort();
        }
        let value = UserStates {
            user_to_state: if rows == "-" {
                Vec::new()
            } else {
                rows.split(';').map(row).collect()
            },
            users_with_positions: set(holders),
            check_all_users_for_liquidatables: flag == "1",
            asset_to_oi_szi: interest,
            open_order_tracker: OpenOrderTracker { user_to_data: [] },
            ar: set(ar),
        };
        let mut out = Vec::new();
        value
            .serialize(&mut rmp_serde::Serializer::new(&mut out))
            .unwrap();
        assert_eq!(out, hex(plain), "{label}: without names");
        // With names the Clearinghouse writer puts the field's own name first.
        let mut out = vec![0xab];
        out.extend_from_slice(b"user_states");
        value
            .serialize(&mut rmp_serde::Serializer::new(&mut out).with_struct_map())
            .unwrap();
        assert_eq!(out, hex(named), "{label}: with names");
        states += 1;
    }
    println!("derived Serialize, rmp-serde 1.3.0: {states} states, bytes equal without and with names; {skipped} with resting orders not compared here");
}
