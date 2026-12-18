#![allow(dead_code)]
use serde::Deserialize;

#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(transparent)]
pub struct Key<T>(pub usize, #[serde(skip)] pub std::marker::PhantomData<T>);
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Plain {
    day: i32,
    seconds: u32,
    nanos: u32,
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Record {
    t: chrono::NaiveDateTime,
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(transparent)]
pub struct Id<T>(pub u64, #[serde(skip)] pub std::marker::PhantomData<T>);
macro_rules! users {
 ($($m:ident,$k:ty,$v:ty);*) => {$(
 pub mod $m {
  use super::*;
  pub type Row = ($k,$v);
  pub fn push(vec:&mut Vec<Row>, row:Row) { vec.push(row) }
  pub fn build(vec:Vec<Row>)->Option<small_map::SmallMap<$k,$v>> {small_map::build(vec)}
 }
 )*}
}
users!(timestamp,Key<Time>,Time;control,Key<Plain>,Plain;record,Id<Record>,Record;other,Id<Plain>,Plain);
