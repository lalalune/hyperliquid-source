//! The two pairs of traded volume as JSON. Project-authored, MIT. Keys are texts of the target; type names are descriptive.
use serde::{Serialize, Serializer};
use std::{fs::File, hint::black_box, io::BufWriter};
mod alloc;

/// Plain numbers: #115 calls the writer of a key and a `u64` (0x465f980, 258 bytes).
pub type ScaledVlm = u64;
pub type RawVlm = u64;
fn is_default<T: Default + PartialEq>(x: &T) -> bool { *x == T::default() }

/// Volume of one day, as maker and as taker: keys `a` and `c`.
#[derive(Serialize, Default, PartialEq)]
pub struct AddCrossScaledVlm { #[serde(skip_serializing_if = "is_default")] pub a: ScaledVlm, #[serde(skip_serializing_if = "is_default")] pub c: ScaledVlm }
/// Volume of one day, scaled and raw: keys `s` and `r`.
#[derive(Serialize, Default, PartialEq)]
pub struct ScaledAndRawVlm { #[serde(skip_serializing_if = "is_default")] pub s: ScaledVlm, #[serde(skip_serializing_if = "is_default")] pub r: RawVlm }

/// Other records of the state: more users of the string and number writers.
pub struct Shown(pub u64);
impl Serialize for Shown { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) } }
#[derive(Serialize)] pub struct User { #[serde(skip_serializing_if = "is_default")] pub u: u64, #[serde(rename = "D")] pub days: Vec<(u32, AddCrossScaledVlm)>, #[serde(rename = "S", skip_serializing_if = "is_default")] pub total: ScaledAndRawVlm }
#[derive(Serialize)] pub struct Named { pub name: String, pub shown: Shown, pub n: u64, pub parts: Vec<String>, pub user: Option<User> }
#[derive(Serialize)] pub struct Counted { pub t: u64, pub k: u32, #[serde(skip_serializing_if = "is_default")] pub w: u64, #[serde(skip_serializing_if = "is_default")] pub v: ScaledVlm }

/// Every JSON writer that the node gives its state records to.
fn written<T: Serialize>() {
    black_box((|x: &T| serde_json::to_vec(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &T, f: File| serde_json::to_writer(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
    black_box((|x: &T, f: File| serde_json::to_writer_pretty(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
}

fn main() {
    written::<AddCrossScaledVlm>();
    written::<ScaledAndRawVlm>();
    written::<User>();
    written::<Named>();
    written::<Vec<Named>>();
    written::<Counted>();
}
