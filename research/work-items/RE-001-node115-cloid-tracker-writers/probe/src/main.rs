use serde::{Serialize, Serializer};
use std::hint::black_box;
#[derive(Hash, Eq, PartialEq)]
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
#[derive(Default)]
struct Buffer(Vec<u8>);
impl std::io::Write for Buffer {
    #[inline]
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.write_all(b)?;
        Ok(b.len())
    }
    #[inline]
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.0
            .try_reserve(b.len())
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(b);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
type Borrowed<'a> = rmp_serde::Serializer<&'a mut Buffer>;
use std::hash::{BuildHasherDefault, DefaultHasher};
type Map<K, V> = indexmap::IndexMap<K, V, BuildHasherDefault<DefaultHasher>>;
#[derive(Hash, Eq, PartialEq)]
struct Cloid([u8; 16]);
impl Serialize for Cloid {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 34], &self.0, s)
    }
}
#[derive(Default, Serialize)]
struct Tracker {
    #[serde(with = "indexmap::map::serde_seq")]
    o: Map<u64, Cloid>,
    #[serde(with = "indexmap::map::serde_seq")]
    c: indexmap::IndexMap<Cloid, u64>,
}
#[derive(Default, Serialize)]
struct Trackers {
    #[serde(with = "indexmap::map::serde_seq")]
    user_trackers: indexmap::IndexMap<Address, Tracker>,
}
fn main() {
    let mut b = Buffer::default();
    let mut w = Borrowed::new(&mut b);
    let f = <Trackers as Serialize>::serialize::<&mut Borrowed>
        as fn(_, _) -> Result<(), rmp_serde::encode::Error>;
    black_box(f)(black_box(&Trackers::default()), black_box(&mut w)).unwrap();
    black_box(b);
    let mut owned = rmp_serde::Serializer::new(Vec::new());
    let g = <Trackers as Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>>
        as fn(_, _) -> Result<(), rmp_serde::encode::Error>;
    black_box(g)(black_box(&Trackers::default()), black_box(&mut owned)).unwrap();
    black_box(owned);
    let mut buf = Vec::new();
    let mut pretty = serde_json::Serializer::pretty(&mut buf);
    let j = <Trackers as Serialize>::serialize::<
        &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
    > as fn(_, _) -> Result<(), serde_json::Error>;
    black_box(j)(black_box(&Trackers::default()), black_box(&mut pretty)).unwrap();
    black_box(pretty);
}
