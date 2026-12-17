#![forbid(unsafe_code)]
#![allow(dead_code)]
// Nested newtypes over generic payloads, deserialized through serde's buffered `Content`.
use serde::{Deserialize, Deserializer};
use std::{collections::BTreeMap, hint::black_box};

#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

/// Plain payload of `8 * N` bytes whose own deserializer stays out of line.
struct Words<const N: usize>([u64; N]);

impl<'de, const N: usize> Deserialize<'de> for Words<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        u64::deserialize(d).map(|v| Self([v; N]))
    }
}

/// Owned payload of `24 + 8 * N` bytes with an allocation niche.
struct Owned<const N: usize>(String, [u64; N]);

impl<'de, const N: usize> Deserialize<'de> for Owned<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|v| Self(v, [0; N]))
    }
}

#[derive(Deserialize)]
struct One<T>(T);
#[derive(Deserialize)]
struct Two<T>(One<T>);
#[derive(Deserialize)]
struct Three<T>(Two<T>);

#[derive(Deserialize)]
struct Record2<A, B> {
    first: A,
    second: B,
}
#[derive(Deserialize)]
struct Record3<A, B, C> {
    first: A,
    second: B,
    third: C,
}
#[derive(Deserialize)]
struct Record4<A, B, C, D> {
    first: A,
    second: B,
    third: C,
    fourth: D,
}
#[derive(Deserialize)]
struct Positional<A, B>(A, B);
#[derive(Deserialize)]
enum Choice<A, B> {
    Left(A),
    Right(B),
}
#[derive(Deserialize)]
enum Flag {
    Up,
    Down,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Buffered<T> {
    Value(T),
    Other(bool),
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum Tagged<T> {
    Value { item: T },
}

fn decode<T: for<'de> Deserialize<'de>>(raw: &[u8]) {
    let _ = black_box(serde_json::from_slice::<T>(raw));
    let _ = black_box(rmp_serde::from_slice::<T>(raw));
}

fn wrap<T: for<'de> Deserialize<'de>>(raw: &[u8]) {
    decode::<Buffered<T>>(raw);
    decode::<Tagged<T>>(raw);
}

#[inline(never)]
fn depths<T: for<'de> Deserialize<'de>>(raw: &[u8]) {
    wrap::<One<T>>(raw);
    wrap::<Two<T>>(raw);
    wrap::<Three<T>>(raw);
}

fn main() {
    let raw = black_box(b"null".as_slice());
    macro_rules! cases { ($($t:ty),* $(,)?) => { $(depths::<$t>(raw);)* }; }
    cases!(
        bool, u8, u16, u32, u64, u128, i64, f64, String, Vec<u64>, Vec<String>,
        Vec<Words<2>>, Vec<Owned<0>>, Vec<(u64, String)>, Option<String>, Option<u64>,
        BTreeMap<String, u64>, BTreeMap<u64, String>, BTreeMap<u64, Words<2>>,
        (u64, u64), (String, u64), (u64, String), [u8; 20], [u8; 32],
        Words<1>, Words<2>, Words<3>, Words<4>, Words<5>, Words<6>, Words<7>, Words<8>,
        Words<10>, Words<12>, Words<16>, Words<24>, Words<32>,
        Owned<0>, Owned<1>, Owned<2>, Owned<3>, Owned<4>, Owned<5>, Owned<6>, Owned<8>,
        Owned<10>, Owned<12>, Owned<16>, Owned<24>, Owned<32>,
        Flag, Choice<u64, String>, Choice<String, String>, Choice<u64, u64>,
        Choice<Words<3>, Words<2>>, Choice<Owned<0>, Words<4>>,
        Positional<u64, u64>, Positional<String, u64>, Positional<String, String>,
        Positional<Words<2>, Words<3>>, Positional<Owned<0>, Words<2>>, Positional<u64, bool>,
        Record2<u64, u64>, Record2<String, u64>, Record2<u64, String>, Record2<String, String>,
        Record2<Vec<u64>, u64>, Record2<Vec<String>, Vec<String>>, Record2<bool, u64>,
        Record2<u32, u32>, Record2<Words<2>, u64>, Record2<Words<3>, u64>, Record2<Words<4>, u64>,
        Record2<Owned<0>, Words<2>>, Record2<Owned<0>, Owned<0>>, Record2<Option<u64>, u64>,
        Record2<String, bool>, Record2<String, Option<u64>>, Record2<String, Option<String>>,
        Record3<u64, u64, u64>, Record3<String, u64, u64>, Record3<u64, u64, bool>,
        Record3<String, String, u64>, Record3<String, String, String>, Record3<u32, u64, bool>,
        Record3<Words<4>, u64, u64>, Record3<Owned<0>, Words<2>, u64>, Record3<u64, String, bool>,
        Record4<u64, u64, u64, u64>, Record4<String, u64, u64, u64>, Record4<u32, bool, u64, u64>,
        Record4<String, String, u64, bool>, Record4<Words<2>, Words<2>, Words<2>, Words<2>>,
        Vec<Record2<u64, u64>>, Vec<Record2<String, u64>>, Vec<Record3<u64, u64, u64>>,
        Option<Record2<u64, u64>>, Option<Record2<String, u64>>, Box<Record2<u64, u64>>,
    );
    macro_rules! arrays { ($($n:literal),*) => { $(
        depths::<[u64; $n]>(raw);
        depths::<Record2<String, [u64; $n]>>(raw);
        depths::<Record2<[u64; $n], bool>>(raw);
    )* }; }
    arrays!(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32);
}

#[test]
fn nested_newtypes_are_transparent() {
    let v: Buffered<Three<Owned<1>>> = serde_json::from_str("\"abc\"").unwrap();
    assert!(matches!(v, Buffered::Value(Three(Two(One(Owned(s, [0]))))) if s == "abc"));
    let v: Buffered<Two<Words<2>>> = rmp_serde::from_slice(&[7]).unwrap();
    assert!(matches!(v, Buffered::Value(Two(One(Words([7, 7]))))));
    let v: Tagged<One<Words<1>>> = serde_json::from_str(r#"{"type":"Value","item":3}"#).unwrap();
    let Tagged::Value {
        item: One(Words([n])),
    } = v;
    assert_eq!(n, 3);
    assert!(matches!(
        serde_json::from_str("true"),
        Ok(Buffered::<Two<Words<1>>>::Other(true))
    ));
    assert!(serde_json::from_str::<Buffered<Two<Words<1>>>>("[]").is_err());
}
