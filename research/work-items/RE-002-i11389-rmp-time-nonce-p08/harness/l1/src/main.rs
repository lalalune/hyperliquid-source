#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Time(pub NaiveDateTime);

#[inline(never)]
fn serialize_newtype_struct<S: Serializer>(s: S, name: &'static str, time: &NaiveDateTime) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, time)
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_newtype_struct(serializer, "Time", &self.0)
    }
}

pub struct Stamp(pub NaiveDateTime);
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_newtype_struct(serializer, "Stamp", &self.0)
    }
}

fn is_zero(v: &u64) -> bool { *v == 0 }

pub mod tn {
    use super::*;
    #[derive(Serialize, Clone, Copy)]
    pub struct TimeNonce {
        #[serde(rename = "t", skip_serializing_if = "Option::is_none")]
        pub t: Option<Time>,
        #[serde(rename = "n", skip_serializing_if = "is_zero")]
        pub n: u64,
    }
}

#[inline(never)]
pub fn anchor_all() {
    let a = black_box(tn::TimeNonce { t: Some(Time(NaiveDateTime::MIN)), n: black_box(3) });
    let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(a.serialize(&mut se).ok());
    black_box(se.into_inner());
    let mut se = rmp_serde::Serializer::new(Vec::new());
    black_box(a.serialize(&mut se).ok());
    black_box(se.into_inner());
    black_box(rmp_serde::to_vec_named(&vec![a; 2]).ok());
    black_box(rmp_serde::to_vec_named(&(black_box(Stamp(NaiveDateTime::MIN)), 1u8)).ok());
    let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(black_box(Stamp(NaiveDateTime::MIN)).serialize(&mut se).ok());
    black_box(se.into_inner());
    let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(serialize_newtype_struct(&mut se, black_box("Time"), &NaiveDateTime::MIN).ok());
    black_box(se.into_inner());
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { anchor_all() }
