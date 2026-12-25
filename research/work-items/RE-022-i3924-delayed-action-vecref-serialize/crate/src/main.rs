#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::ser::{SerializeStruct, Serializer};
use serde::Serialize;
use std::hint::black_box;
use dt::*;
pub struct Tracker {
    pub delayed: Vec<DelayedAction>,
    pub a: u64,
    pub b: u64,
    pub c: Option<u64>,
    pub d: bool,
    pub e: Vec<(u64, bool, Option<u64>)>,
}
impl Serialize for Tracker {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = s.serialize_tuple(6)?;
        t.serialize_element(&Queue2(&self.delayed))?;
        t.serialize_element(&self.a)?;
        t.serialize_element(&self.b)?;
        t.serialize_element(&self.c)?;
        t.serialize_element(&self.d)?;
        t.serialize_element(&self.e)?;
        t.end()
    }
}
pub struct Queue2<'a>(pub &'a Vec<DelayedAction>);
impl Serialize for Queue2<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().filter(|d| black_box(d.is_frontend)))
    }
}


#[inline(never)]
pub fn named<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(v)
}
#[inline(never)]
pub fn compact<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(v)
}
#[inline(never)]
#[inline(never)]
pub fn write_ref<T: Serialize>(buf: &mut Vec<u8>, v: &T) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(&mut rmp_serde::Serializer::new(buf).with_struct_map())
}
#[inline(never)]
pub fn run(n: u64, q: &Queue, st: &Statuses) {
    let mut buf = Vec::new();
    let tr = Tracker { delayed: black_box(Vec::new()), a: n, b: n, c: Some(n), d: true, e: black_box(vec![(n, true, None)]) };
    let _ = black_box(named(&tr));
    let _ = black_box(compact(&tr));
    let _ = black_box(named(q));
    let _ = black_box(named(st));
    let _ = black_box(write_ref(&mut buf, &tr));
    let _ = black_box(write_ref(&mut buf, q));
    black_box(&buf);
}

fn main() {
    let n = std::env::args().count() as u64;
    let id = Id { height: n, tx_index: n + 1 };
    let d = DelayedAction {
        expires_after: if n > 3 { Some(n) } else { None },
        action: Action([n; 30]),
        id,
        user: H160([n as u8; 20]),
        is_frontend: n & 1 == 1,
        broadcaster: if n > 2 { Some(H160([1; 20])) } else { None },
    };
    let q = Queue(vec![d]);
    let _ = black_box(named(&q));
    let _ = black_box(compact(&q));
    let st = Statuses(vec![Status::Delayed(Delayed { id, delayed_until: n }), Status::Done]);
    let _ = black_box(named(&st));
    let _ = black_box(compact(&st));
    let buf: Vec<u8> = Vec::new();
    black_box(&buf);
    run(n, &q, &st);
}
