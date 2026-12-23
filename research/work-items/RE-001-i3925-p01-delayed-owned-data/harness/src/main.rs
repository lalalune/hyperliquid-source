use serde::{Serialize, Serializer};
use std::hint::black_box;
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
use serde::ser::SerializeStruct;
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
#[derive(Serialize)]
struct Id {
    height: u64,
    tx_index: u64,
}
struct Delayed {
    delayed_until: u64,
    id: Id,
}
impl Serialize for Delayed {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_struct("Delayed", 2)?;
        seq.serialize_field("delayedUntil", &self.delayed_until)?;
        emit_id(&mut seq, &self.id)?;
        seq.end()
    }
}
#[inline(never)]
fn emit_id<S: SerializeStruct>(s: &mut S, v: &Id) -> Result<(), S::Error> {
    s.serialize_field("id", v)
}
#[derive(Serialize)]
struct Hardfork {
    version: u64,
    round: u64,
}
type Fields<'a, 'b> = <&'a mut Borrowed<'b> as Serializer>::SerializeStruct;
type ResultField = Result<(), rmp_serde::encode::Error>;
#[inline(never)]
fn proposer(mut s: Fields<'_, '_>, v: &Address) -> ResultField {
    s.serialize_field("proposer", v)
}
#[inline(never)]
fn hardfork(mut s: Fields<'_, '_>, v: &Hardfork) -> ResultField {
    s.serialize_field("hardfork", v)
}
#[inline(never)]
fn delayed(mut s: Fields<'_, '_>, v: &Delayed) -> ResultField {
    s.serialize_field("data", v)
}
#[inline(never)]
fn clock(mut s: Fields<'_, '_>, k: &'static str, v: &chrono::NaiveDateTime) -> ResultField {
    s.serialize_field(k, v)
}
fn zero(n: &u64) -> bool {
    *n == 0
}
#[derive(Serialize)]
struct Group {
    #[serde(skip_serializing_if = "zero")]
    t: u64,
    #[serde(skip_serializing_if = "zero")]
    s: u64,
    #[serde(skip_serializing_if = "zero")]
    c: u64,
    #[serde(skip_serializing_if = "zero")]
    u: u64,
    #[serde(skip_serializing_if = "zero")]
    l: u64,
}
#[inline(never)]
fn group(mut s: Fields<'_, '_>, k: &'static str, v: &Group) -> ResultField {
    s.serialize_field(k, v)
}
#[derive(Serialize, Default)]
struct Bucket {
    #[serde(skip_serializing_if = "zero")]
    n: u64,
    #[serde(skip_serializing_if = "epoch")]
    t: chrono::NaiveDateTime,
}
fn epoch(time: &chrono::NaiveDateTime) -> bool {
    *time == chrono::NaiveDateTime::default()
}
#[inline(never)]
fn bucket(mut s: Fields<'_, '_>, k: &'static str, v: &Bucket) -> ResultField {
    s.serialize_field(k, v)
}
fn main() {
    owned();
    black_box(Bucket::serialize::<&mut Borrowed> as *const ());
    let mut b = Buffer::default();
    let mut s = Borrowed::new(&mut b);
    proposer(
        black_box(&mut s).serialize_struct("Block", 1).unwrap(),
        black_box(&Address([0; 20])),
    )
    .unwrap();
    hardfork(
        black_box(&mut s).serialize_struct("Block", 1).unwrap(),
        black_box(&Hardfork {
            version: 0,
            round: 0,
        }),
    )
    .unwrap();
    delayed(
        black_box(&mut s).serialize_struct("Reply", 1).unwrap(),
        black_box(&Delayed {
            delayed_until: 2,
            id: Id {
                height: 1,
                tx_index: 0,
            },
        }),
    )
    .unwrap();
    clock(
        black_box(&mut s).serialize_struct("Context", 1).unwrap(),
        black_box("time"),
        black_box(&chrono::NaiveDateTime::MIN),
    )
    .unwrap();
    for key in ["M", "b", "c"] {
        group(
            black_box(&mut s).serialize_struct("Counters", 1).unwrap(),
            key,
            black_box(&Group {
                t: 1,
                s: 0,
                c: 2,
                u: 0,
                l: 3,
            }),
        )
        .unwrap();
    }
    for key in ["s", "t"] {
        bucket(
            black_box(&mut s).serialize_struct("Counters", 1).unwrap(),
            key,
            black_box(&Bucket::default()),
        )
        .unwrap();
    }
    black_box(b);
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
type OwnedFields<'a> = <&'a mut Owned as Serializer>::SerializeStruct;
#[derive(Serialize)]
struct User(Address);
struct EvmHash([u8; 32]);
impl Serialize for EvmHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
        } else {
            s.serialize_bytes(&self.0)
        }
    }
}
enum Origin {
    Evm(EvmHash),
    Broadcaster(User),
}
impl Serialize for Origin {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Evm(hash) => s.serialize_newtype_variant("Origin", 0, "Evm", hash),
            Self::Broadcaster(who) => s.serialize_newtype_variant("Origin", 1, "Broadcaster", who),
        }
    }
}

#[inline(never)]
fn broadcaster(mut s: OwnedFields<'_>, v: &Origin) -> ResultField {
    s.serialize_field("broadcaster", v)
}
struct Proposal([u8; 32]);
impl Serialize for Proposal {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
    }
}
#[inline(never)]
fn proposal(mut s: OwnedFields<'_>, v: &Proposal) -> Result<(), rmp_serde::encode::Error> {
    s.serialize_field("data", v)
}
#[inline(never)]
fn token(mut s: OwnedFields<'_>, v: &u64) -> Result<(), rmp_serde::encode::Error> {
    s.serialize_field("data", v)
}
#[inline(never)]
fn delayed_owned(s: &mut OwnedFields<'_>, v: &Delayed) -> Result<(), rmp_serde::encode::Error> {
    s.serialize_field("data", v)
}
#[inline(never)]
fn owned() {
    delayed_owned(
        &mut black_box(&mut Owned::new(Vec::new())).serialize_struct("Response", 1).unwrap(),
        black_box(&Delayed { delayed_until: 2, id: Id { height: 3, tx_index: 4 } }),
    )
    .unwrap();
    black_box(Origin::serialize::<&mut Owned> as *const ());
    let mut s = Owned::new(Vec::new());
    proposal(
        black_box(&mut s).serialize_struct("Response", 1).unwrap(),
        black_box(&Proposal([0; 32])),
    )
    .unwrap();
    token(
        black_box(&mut s).serialize_struct("Response", 1).unwrap(),
        black_box(&123),
    )
    .unwrap();
    for value in [
        Origin::Evm(EvmHash([0; 32])),
        Origin::Broadcaster(User(Address([0; 20]))),
    ] {
        broadcaster(
            black_box(&mut s).serialize_struct("Event", 1).unwrap(),
            black_box(&value),
        )
        .unwrap();
    }
    black_box(s);
}
