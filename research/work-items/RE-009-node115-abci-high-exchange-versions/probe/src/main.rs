#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(hex_display::hex(&mut [0u8; 42], &self.0, false))
    }
}
struct Rows<T>(base_l1map::L1Map<Address, T>);
impl<T: Serialize> Serialize for Rows<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}
struct Time(chrono::NaiveDateTime);

#[inline(never)]
fn serialize_stamp<S: Serializer>(
    s: S,
    name: &'static str,
    stamp: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, stamp)
}

impl Serialize for Time {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_stamp(s, "Time", &self.0)
    }
}

#[derive(Serialize)]
struct VersionTime {
    version: Option<Address>,
    time: Time,
}
#[inline(never)]
fn versions<S: SerializeStruct>(s: &mut S, rows: &Rows<VersionTime>) -> Result<(), S::Error> {
    s.serialize_field("vpv", rows)
}
struct Fields(Rows<VersionTime>);
impl Serialize for Fields {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut state = s.serialize_struct("Fields", 1)?;
        versions(&mut state, &self.0)?;
        state.end()
    }
}
fn main() {
    black_box(serialize_stamp::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    black_box(rmp_serde::to_vec_named::<Time> as fn(&Time) -> _);
    black_box(rmp_serde::to_vec_named::<Fields> as fn(&Fields) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use base_l1map::L1Map;

    #[test]
    fn version_is_present_even_when_nil() {
        for present in [false, true] {
            let item = VersionTime {
                version: present.then_some(Address([0x0a; 20])),
                time: Time(chrono::DateTime::UNIX_EPOCH.naive_utc()),
            };
            let mut value = if present {
                b"\xd9\x2a0x0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a".to_vec()
            } else {
                vec![0xc0]
            };
            let stamp = b"\xb31970-01-01T00:00:00";
            let mut named = b"\x82\xa7version".to_vec();
            named.extend(&value);
            named.extend(b"\xa4time");
            named.extend(stamp);
            assert_eq!(rmp_serde::to_vec_named(&item).unwrap(), named);
            value.insert(0, 0x92);
            value.extend(stamp);
            assert_eq!(rmp_serde::to_vec(&item).unwrap(), value);
        }
    }

    #[test]
    fn empty_variants_write_the_same_field() {
        for map in [
            L1Map::Small(Default::default()),
            L1Map::Large(Default::default()),
        ] {
            let f = Fields(Rows(map));
            assert_eq!(rmp_serde::to_vec_named(&f).unwrap(), b"\x81\xa3vpv\x90");
            assert_eq!(rmp_serde::to_vec(&f).unwrap(), [0x91, 0x90]);
        }
    }
}
