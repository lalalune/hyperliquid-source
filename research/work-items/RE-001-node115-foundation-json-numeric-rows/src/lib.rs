#![allow(dead_code)]
use serde::Deserialize;
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Pair {
    a: u32,
    b: u32,
    c: u32,
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Triple {
    a: u64,
    b: u64,
    c: u64,
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Six {
    a: [u64; 6],
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Nine {
    a: [u64; 9],
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Maybe {
    a: Option<u32>,
    b: [u32; 14],
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Large {
    a: Option<u64>,
    b: [u64; 20],
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Wide {
    a: Option<u64>,
    b: [u64; 23],
}
#[derive(Deserialize, PartialEq, Eq, Ord, PartialOrd)]
#[serde(transparent)]
pub struct Key<T>(pub u64, #[serde(skip)] pub std::marker::PhantomData<T>);
// Emit separate library users of vector growth, as in the Wave 3 probe.
macro_rules! rows {
    ($($v:ident),*) => {$(
        #[allow(non_snake_case)]
        pub mod $v {
            pub type Row = (crate::Key<crate::$v>, crate::$v);
            pub fn push(vec: &mut Vec<Row>, row: Row) { vec.push(row) }
            pub fn build(vec: Vec<Row>) -> Option<small_map::SmallMap<crate::Key<crate::$v>, crate::$v>> {
                small_map::build(vec)
            }
        }
    )*}
}
pub mod users {
    rows!(Pair, Triple, Six, Nine, Maybe, Large, Wide);
}
