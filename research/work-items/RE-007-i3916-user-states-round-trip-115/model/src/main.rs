//! RE-007 #3916 (project-authored, MIT). The inputs of this packet read with
//! derived `Deserialize` under rmp-serde 1.3.0 and written back, compared with
//! what node #115's reader and writer give for the same bytes (`vectors.tsv`).
//!
//! The types hold only what the inputs hold. The two collections with their own
//! rules are written out: an ordered map that takes a list of pairs, refuses a
//! repeated key and keeps its rows by key, and a list of users that refuses a
//! repeated user and keeps the order given. Inputs whose tracker holds resting
//! orders are skipped.
//!
//! `u` is typed `i64`. The node's reader also takes a list there and keeps its
//! first element; this reader refuses the list, and `main` prints those inputs.
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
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

impl<'de> Deserialize<'de> for User {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = text.strip_prefix("0x").filter(|v| v.len() == 40);
        let digits = digits.ok_or_else(|| D::Error::custom("address"))?;
        let mut out = [0; 20];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).map_err(D::Error::custom)?;
        }
        Ok(User(out))
    }
}

/// Rows kept by key; read from a map or a list of pairs; a repeated key is an error.
#[derive(PartialEq)]
struct Ordered<K, V>(BTreeMap<K, V>);

impl<K, V> Default for Ordered<K, V> {
    fn default() -> Self {
        Ordered(BTreeMap::new())
    }
}

impl<K: Serialize, V: Serialize> Serialize for Ordered<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for Ordered<K, V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = Ordered<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map or a sequence of tuples")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((key, value)) = seq.next_element::<(K, V)>()? {
                    if out.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate key"));
                    }
                }
                Ok(Ordered(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<K, V>()? {
                    if out.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate key"));
                    }
                }
                Ok(Ordered(out))
            }
        }
        deserializer.deserialize_any(Rows(PhantomData))
    }
}

/// Users in the order given; a repeated user is an error.
struct Listed<V>(Vec<(User, V)>);

impl<V: Serialize> Serialize for Listed<V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Listed<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = Vec::<(User, V)>::deserialize(deserializer)?;
        let mut seen = BTreeSet::new();
        for (user, _) in &rows {
            if !seen.insert(*user) {
                return Err(D::Error::custom("duplicate key"));
            }
        }
        Ok(Listed(rows))
    }
}

/// A position; no input holds one.
#[derive(Serialize, Deserialize, PartialEq)]
struct Position {}

#[derive(Serialize, Deserialize, Default, PartialEq)]
struct PositionMap {
    #[serde(rename = "p", default, skip_serializing_if = "is_default")]
    perp_to_position: Ordered<u64, Position>,
    #[serde(rename = "n", default, skip_serializing_if = "is_default")]
    n_open_positions: usize,
}

#[derive(Serialize, Deserialize, Default, PartialEq)]
struct ScaledAndRawVlm {
    #[serde(default, skip_serializing_if = "is_default")]
    s: u64,
    #[serde(default, skip_serializing_if = "is_default")]
    r: u64,
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
struct PerpUserState {
    #[serde(default, skip_serializing_if = "is_default")]
    u: i64,
    #[serde(default, skip_serializing_if = "is_default")]
    p: PositionMap,
    /// Daily volumes and the time `l`; no input holds either.
    #[serde(default, skip_serializing_if = "is_default")]
    D: Ordered<String, (u64, u64)>,
    #[serde(default, skip_serializing_if = "is_default")]
    l: String,
    #[serde(default, skip_serializing_if = "is_default")]
    S: ScaledAndRawVlm,
    #[serde(default, skip_serializing_if = "is_default")]
    r: u64,
}

/// The tracker without users, the only one read here.
#[derive(Serialize, Deserialize)]
struct OpenOrderTracker {
    user_to_data: [(); 0],
}

#[derive(Serialize, Deserialize)]
struct UserStates {
    user_to_state: Listed<PerpUserState>,
    users_with_positions: BTreeSet<User>,
    check_all_users_for_liquidatables: bool,
    asset_to_oi_szi: Ordered<u64, i64>,
    open_order_tracker: OpenOrderTracker,
    ar: BTreeSet<User>,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn write(value: &UserStates, named: bool) -> Vec<u8> {
    if named {
        let mut out = vec![0xab];
        out.extend_from_slice(b"user_states");
        let mut writer = rmp_serde::Serializer::new(&mut out).with_struct_map();
        value.serialize(&mut writer).unwrap();
        out
    } else {
        let mut out = Vec::new();
        value.serialize(&mut rmp_serde::Serializer::new(&mut out)).unwrap();
        out
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("vectors.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let (mut agree, mut skipped) = ([0usize; 3], 0);
    let mut differ = Vec::new();
    for line in text.lines() {
        let cells: Vec<_> = line.split('\t').collect();
        let [label, form, input, outcome, _shape, plain, named] = cells[..] else {
            panic!("line {line}");
        };
        if label == "tracker" || label == "full,tracker" {
            skipped += 1;
            continue;
        }
        let got = rmp_serde::from_slice::<UserStates>(&hex(input));
        let same = match (&got, outcome.strip_prefix("rejected: ")) {
            (Err(why), Some(node)) => why.to_string() == node,
            (Ok(value), None) => write(value, false) == hex(plain) && write(value, true) == hex(named),
            _ => false,
        };
        if same {
            agree[if got.is_err() { 2 } else if outcome == "same" { 0 } else { 1 }] += 1;
        } else {
            // Where the node's reader takes a list for the number `u`, this one refuses the list.
            let Err(why) = &got else {
                panic!("{label} {form}: accepted with other bytes");
            };
            let why = why.to_string();
            assert!(form == "plain" && why.starts_with("wrong msgpack marker FixArray"), "{label} {form}: {why}");
            differ.push(format!("{label}: node {outcome}; here rejected: {why}"));
        }
    }
    println!(
        "derived Deserialize and Serialize, rmp-serde 1.3.0: {} inputs agree with the node ({} same bytes, {} kept order, {} rejected with the same text); {} with resting orders not compared here",
        agree.iter().sum::<usize>(), agree[0], agree[1], agree[2], skipped
    );
    println!("{} inputs without names differ, each where the node takes a list for `u`:", differ.len());
    for line in differ {
        println!("  {line}");
    }
}
