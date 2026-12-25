#![forbid(unsafe_code)]
//! Rebuild of the MessagePack writer of the outcome deployer record (node 115 0x3c0ad30).
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Stand-in for base L1Map: sorted ring up to 64 rows, tree above that. Its writer stays out of line.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        L1Map::Small(VecDeque::new())
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            L1Map::Small(rows) => s.collect_map(rows.iter().map(|(k, v)| (k, v))),
            L1Map::Large(tree) => s.collect_map(tree.iter()),
        }
    }
}

/// Time(NaiveDateTime). Stand-in: the newtype writer is one out-of-line helper taking the name,
/// like the 27-caller helper 0x41a0380 in node 115.
#[derive(Default)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(Default)]
pub struct OtherTime(pub chrono::NaiveDateTime);
#[inline(never)]
fn emit<S: serde::Serializer>(s: S, name: &'static str, t: &chrono::NaiveDateTime) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit(s, "Time", &self.0)
    }
}
impl Serialize for OtherTime {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit(s, "UpdateTime", &self.0)
    }
}

/// Outcome deployer record, the value of an Address-keyed map. Rust field names are inferred;
/// the serde names are the linked key strings.
#[derive(Serialize, Default)]
pub struct Deployer {
    #[serde(rename = "at")]
    pub registered_at: Time,
    #[serde(rename = "ndo")]
    pub next_outcome: u64,
    #[serde(rename = "vnm")]
    pub venue_name: String,
    #[serde(rename = "a")]
    pub active: bool,
    #[serde(rename = "sd")]
    pub sub_deployers: L1Map<u64, u64>,
}

fn writers<T: Serialize + Default>() {
    let v = T::default();
    let _ = black_box(rmp_serde::to_vec(black_box(&v)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&v)));
    let mut m = BTreeMap::new();
    m.insert(1u64, v);
    let _ = black_box(rmp_serde::to_vec(black_box(&m)));
}

fn main() {
    writers::<Deployer>();
    writers::<OtherTime>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Deployer, venue_name), 0);
        assert_eq!(offset_of!(Deployer, sub_deployers), 0x18);
        assert_eq!(offset_of!(Deployer, next_outcome), 0x38);
        assert_eq!(offset_of!(Deployer, registered_at), 0x40);
        assert_eq!(offset_of!(Deployer, active), 0x4c);
        assert_eq!(size_of::<Deployer>(), 0x50);
    }

    #[test]
    fn encodings() {
        let mut d = Deployer::default();
        d.next_outcome = 7;
        d.venue_name = "v".into();
        d.active = true;
        let named = rmp_serde::to_vec_named(&d).unwrap();
        let mut want = vec![0x85, 0xa2, b'a', b't', 0xb3];
        want.extend_from_slice(b"1970-01-01T00:00:00");
        want.extend_from_slice(&[0xa3, b'n', b'd', b'o', 7, 0xa3, b'v', b'n', b'm', 0xa1, b'v', 0xa1, b'a', 0xc3, 0xa2, b's', b'd', 0x80]);
        assert_eq!(named, want);
        let compact = rmp_serde::to_vec(&d).unwrap();
        let mut want = vec![0x95, 0xb3];
        want.extend_from_slice(b"1970-01-01T00:00:00");
        want.extend_from_slice(&[7, 0xa1, b'v', 0xc3, 0x80]);
        assert_eq!(compact, want);
    }
}
