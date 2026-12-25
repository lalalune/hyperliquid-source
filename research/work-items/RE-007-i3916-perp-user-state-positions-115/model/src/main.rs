//! RE-007 #3916 (project-authored, MIT). The positions of a `user_to_state`
//! row written with derived `Serialize` and rmp-serde 1.3.0, compared with the
//! bytes node #115 writes for the same rows (`vectors.tsv` of this packet).
//!
//! Only what the vectors hold is typed. Fields `D`, `l` and `S` of the row are
//! at their defaults in every vector and are left out of the type here.
use serde::Serialize;

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Serialize, PartialEq)]
enum Leverage {
    #[serde(rename = "C")]
    Cross(u32),
    #[serde(rename = "I")]
    Isolated {
        #[serde(rename = "l")]
        leverage: u32,
        #[serde(rename = "u")]
        raw_usd: i64,
    },
}

impl Default for Leverage {
    /// #115 leaves `l` out at tag 0 with the number 20.
    fn default() -> Self {
        Leverage::Cross(20)
    }
}

#[derive(Serialize, PartialEq)]
struct MarginTableId(u32);

impl Default for MarginTableId {
    /// #115 leaves `M` out at 20.
    fn default() -> Self {
        MarginTableId(20)
    }
}

#[derive(Serialize, Default, PartialEq)]
struct CumFunding {
    #[serde(skip_serializing_if = "is_default")]
    a: i64,
    #[serde(skip_serializing_if = "is_default")]
    o: i64,
    #[serde(skip_serializing_if = "is_default")]
    c: i64,
}

#[derive(Serialize)]
#[allow(non_snake_case)]
struct Position {
    #[serde(skip_serializing_if = "is_default")]
    s: i64,
    #[serde(skip_serializing_if = "is_default")]
    l: Leverage,
    #[serde(skip_serializing_if = "is_default")]
    M: MarginTableId,
    #[serde(skip_serializing_if = "is_default")]
    f: CumFunding,
    #[serde(skip_serializing_if = "is_default")]
    e: u64,
}

#[derive(Serialize)]
struct PositionMap {
    #[serde(rename = "p", skip_serializing_if = "Vec::is_empty")]
    perp_to_position: Vec<(u64, Position)>,
    #[serde(rename = "n", skip_serializing_if = "is_default")]
    n_open_positions: usize,
}

impl PositionMap {
    fn is_default(&self) -> bool {
        self.perp_to_position.is_empty() && self.n_open_positions == 0
    }
}

#[derive(Serialize)]
struct PerpUserState {
    #[serde(skip_serializing_if = "is_default")]
    u: i64,
    #[serde(skip_serializing_if = "PositionMap::is_default")]
    p: PositionMap,
    #[serde(skip_serializing_if = "is_default")]
    r: u64,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn position(cell: &str) -> (u64, Position) {
    let parts: Vec<_> = cell.split(',').collect();
    let [key, size, kind, number, usd, table, a, o, c, entry] = parts[..] else {
        panic!("position {cell}");
    };
    let number = number.parse().unwrap();
    let l = match kind {
        "C" => Leverage::Cross(number),
        "I" => Leverage::Isolated {
            leverage: number,
            raw_usd: usd.parse().unwrap(),
        },
        _ => panic!("leverage {kind}"),
    };
    let position = Position {
        s: size.parse().unwrap(),
        l,
        M: MarginTableId(table.parse().unwrap()),
        f: CumFunding {
            a: a.parse().unwrap(),
            o: o.parse().unwrap(),
            c: c.parse().unwrap(),
        },
        e: entry.parse().unwrap(),
    };
    (key.parse().unwrap(), position)
}

fn main() {
    let path = std::env::args().nth(1).expect("vectors.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let (mut states, mut positions, mut trees) = (0, 0, 0);
    for line in text.lines() {
        let cells: Vec<_> = line.split('\t').collect();
        let [label, state, plain, named] = cells[..] else {
            panic!("line {line}");
        };
        let parts: Vec<_> = state.split(':').collect();
        // Head and spare say where the ring lies in memory; they do not change the bytes.
        let [u, count, kind, _head, _spare, r, rows] = parts[..] else {
            panic!("state {state}");
        };
        let mut rows: Vec<_> = if rows == "-" {
            Vec::new()
        } else {
            rows.split(';').map(position).collect()
        };
        positions += rows.len();
        if kind == "tree" {
            // A tree is walked in key order; a ring in the order its rows lie.
            rows.sort_by_key(|(key, _)| *key);
            trees += 1;
        }
        let value = PerpUserState {
            u: u.parse().unwrap(),
            p: PositionMap {
                perp_to_position: rows,
                n_open_positions: count.parse().unwrap(),
            },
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
    println!("derived Serialize, rmp-serde 1.3.0: {states} states ({trees} trees), {positions} positions, bytes equal without and with names");
}
