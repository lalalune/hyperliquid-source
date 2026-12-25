//! Keeps one `Serialize` instance per writer and enough unrelated users of the
//! serde runtime for its helpers to stay out of line, as they are in the node.
use rmp_serde::config::{DefaultConfig, StructMapConfig};
use serde::{Serialize, Serializer};
use serde_json::ser::PrettyFormatter;
use std::hint::black_box;

type Json<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>>;
type Owned = rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>;

fn one<S: Serializer, T: Serialize>(n: usize) {
    if n > 7 {
        black_box(<T as Serialize>::serialize::<S> as fn(&T, S) -> Result<S::Ok, S::Error>);
    }
}

pub fn pin<T: Serialize>(n: usize) {
    one::<&mut Json<'_>, T>(n);
    one::<&mut Compact<'_>, T>(n);
    one::<&mut Owned, T>(n);
    if n > 7 {
        // `to_vec_named` is the only way to name the private `FallibleWriter`.
        black_box((named::<T> as fn(&T) -> usize, owned::<T> as fn(&T) -> usize));
    }
}

#[inline(never)]
fn named<T: Serialize>(v: &T) -> usize {
    rmp_serde::to_vec_named(v).unwrap().len()
}
#[inline(never)]
fn compact<T: Serialize>(v: &T) -> usize {
    rmp_serde::to_vec(v).unwrap().len()
}
#[inline(never)]
fn owned<T: Serialize>(v: &T) -> usize {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).unwrap();
    s.into_inner().len()
}

/// Written through `collect_str`, like the decimal and address newtypes.
#[derive(Default)]
struct Shown(u64);
impl Serialize for Shown {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

macro_rules! others {
    ($($name:ident { $($f:ident),* })*) => {
        $(#[derive(Serialize, Default)]
        struct $name {
            $($f: u64,)*
            s: String,
            v: Vec<f64>,
            o: u32,
            d: Shown,
        })*
        pub fn pin_others(n: usize) {
            let mut t = 0;
            $(
                pin::<$name>(n);
                let x = black_box($name::default());
                t += named(&x) + compact(&x) + owned(&x);
            )*
            black_box(t);
        }
    };
}
others! {
    A1 { a1, b1 } A2 { c2, d2, e2 } A3 { f3, g3 } A4 { h4, i4, j4 } A5 { k5, l5 } A6 { p6, q6, r6 }
    A7 { alpha, beta, gamma, delta, epsilon, zeta } A8 { field_one, field_two, field_three, field_four }
    A9 { x, y, z } B1 { left, right } B2 { open, high, low, close } B3 { start, end }
}
