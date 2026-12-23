#![allow(dead_code, non_snake_case)]
use serde::ser::{Serialize, SerializeStruct, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(PartialEq, Default, Clone, Copy)]
enum Abstraction {
    #[default]
    E,
    I,
    Z,
    U,
    P,
}
impl Serialize for Abstraction {
    #[cfg_attr(not(key), inline(never))]
    #[cfg_attr(key, inline(always))]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::E => s.serialize_unit_variant("Abstraction", 0, "e"),
            Self::I => s.serialize_unit_variant("Abstraction", 1, "i"),
            Self::Z => s.serialize_unit_variant("Abstraction", 2, "z"),
            Self::U => s.serialize_unit_variant("Abstraction", 3, "u"),
            Self::P => s.serialize_unit_variant("Abstraction", 4, "p"),
        }
    }
}
#[derive(PartialEq, Default)]
struct Time(chrono::NaiveDateTime);
impl Serialize for Time {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Time", &self.0)
    }
}
#[inline(never)]
fn abstraction<S: SerializeStruct>(s: &mut S, a: &Abstraction) -> Result<(), S::Error> {
    s.serialize_field("a", a)
}
#[inline(never)]
fn switch<S: SerializeStruct>(s: &mut S, value: &Option<Flag>) -> Result<(), S::Error> {
    s.serialize_field("s", value)
}
#[inline(never)]
fn named<S: SerializeStruct>(s: &mut S, k: &'static str, a: Abstraction) -> Result<(), S::Error> {
    s.serialize_field(k, &a)
}
#[derive(Clone, Copy, PartialEq)]
enum Flag {
    S,
    V,
}
impl Serialize for Flag {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::S => s.serialize_unit_variant("Flag", 0, "s"),
            Self::V => s.serialize_unit_variant("Flag", 1, "v"),
        }
    }
}
#[derive(Default)]
struct Ust {
    ln: u64,
    R: usize,
    C: i64,
    P: i64,
    t: Time,
    no: usize,
    f: bool,
    r: usize,
    a: Abstraction,
    s: Option<Flag>,
}
fn zero<T: PartialEq + Default>(x: &T) -> bool {
    *x == T::default()
}
impl Serialize for Ust {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let n = 0
            + if zero(&self.ln) { 0 } else { 1 }
            + if zero(&self.R) { 0 } else { 1 }
            + if zero(&self.C) { 0 } else { 1 }
            + if zero(&self.P) { 0 } else { 1 }
            + if zero(&self.t) { 0 } else { 1 }
            + if zero(&self.no) { 0 } else { 1 }
            + if zero(&self.f) { 0 } else { 1 }
            + if zero(&self.r) { 0 } else { 1 }
            + if zero(&self.a) { 0 } else { 1 }
            + if zero(&self.s) { 0 } else { 1 };
        let mut o = s.serialize_struct("UserState", n)?;
        // The first five absent fields use serde skip_field. Its default
        // implementation for this MessagePack compound is a no-op.
        if !zero(&self.ln) {
            o.serialize_field("ln", &self.ln)?;
        } else {
            o.skip_field("ln")?;
        }
        if !zero(&self.R) {
            o.serialize_field("R", &self.R)?;
        } else {
            o.skip_field("R")?;
        }
        if !zero(&self.C) {
            o.serialize_field("C", &self.C)?;
        } else {
            o.skip_field("C")?;
        }
        if !zero(&self.P) {
            o.serialize_field("P", &self.P)?;
        } else {
            o.skip_field("P")?;
        }
        if !zero(&self.t) {
            o.serialize_field("t", &self.t)?;
        } else {
            o.skip_field("t")?;
        }
        if !zero(&self.no) {
            o.serialize_field("no", &self.no)?;
        }
        if !zero(&self.f) {
            o.serialize_field("f", &self.f)?;
        }
        if !zero(&self.r) {
            o.serialize_field("r", &self.r)?;
        }
        if !zero(&self.a) {
            #[cfg(not(key))]
            abstraction(&mut o, &self.a)?;
            #[cfg(key)]
            named(&mut o, "a", self.a)?;
        }
        if !zero(&self.s) {
            switch(&mut o, &self.s)?;
        }
        o.end()
    }
}
type Buffered = rmp_serde::Serializer<Vec<u8>>;
fn context<S: Serializer>(s: S, a: &Abstraction) -> Result<S::Ok, S::Error> {
    let mut o = s.serialize_struct("Context", 1)?;
    #[cfg(key)]
    named(&mut o, "abstraction", *a)?;
    #[cfg(not(key))]
    black_box(Abstraction::serialize::<S> as *const ());
    o.end()
}
fn time<S: Serializer>(s: S, n: &'static str, t: &Time) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(n, &t.0)
}

struct Dynamic(&'static str, Time);
impl Serialize for Dynamic {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(self.0, &self.1 .0)
    }
}
struct Context(Abstraction);
impl Serialize for Context {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        context(s, &self.0)
    }
}
fn main() {
    black_box(rmp_serde::to_vec_named::<Ust> as *const ());
    black_box(rmp_serde::to_vec_named::<Context> as *const ());
    black_box(rmp_serde::to_vec_named::<Dynamic> as *const ());
    black_box(Ust::serialize::<&mut Buffered> as *const ());
    black_box(rmp_serde::to_vec::<Ust> as *const ());
    black_box(rmp_serde::to_vec::<Vec<Ust>> as *const ());
    black_box(u8::from as fn(rmp::Marker) -> u8);
    black_box(Flag::serialize::<&mut Buffered> as *const ());
    black_box(context::<&mut Buffered> as *const ());
    black_box(time::<&mut Buffered> as *const ());
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(10));
    black_box(words);
    // Keep the alternative element widths in the constant-key profile.
    #[cfg(not(key))]
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    #[cfg(not(key))]
    black_box(Vec::<[u8; 1500]>::reserve as fn(&mut Vec<[u8; 1500]>, usize));
}

#[cfg(test)]
mod wire;
