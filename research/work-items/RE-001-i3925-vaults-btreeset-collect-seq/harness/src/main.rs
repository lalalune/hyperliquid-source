// MIT. Clean-room harness for node 115 rmp-serde collect_seq<BTreeSet<H160>> (issue 3925); see ../README.md.
#![forbid(unsafe_code)]
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};
use primitive_types::H160;
use serde::{Serialize, Serializer};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Default)]
pub struct Fx(u64);
impl Hasher for Fx {
    fn finish(&self) -> u64 { self.0 }
    fn write(&mut self, b: &[u8]) { for x in b { self.0 = self.0.rotate_left(5) ^ (*x as u64); self.0 = self.0.wrapping_mul(0x517cc1b727220a95); } }
}

pub mod time {
    use std::fmt;
    use serde::{Serialize, Serializer};
pub struct Ts { pub d: i32, pub s: u32, pub f: u32 }
impl fmt::Display for Ts {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{}T{}.{}", self.d, self.s, self.f) }
}
impl Serialize for Ts {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        struct W<'a>(&'a Ts);
        impl fmt::Display for W<'_> { fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Display::fmt(self.0, f) } }
        s.collect_str(&W(self))
    }
}
#[derive(Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
}
pub use time::*;
#[derive(Serialize)]
pub struct Secs(pub f64);
#[derive(Serialize)]
pub struct Ev1 { pub t: Time, pub x: u64 }
#[derive(Serialize)]
pub struct Ev2 { pub a: Time, pub b: Time, pub c: String }
#[derive(Serialize)]
pub struct Ev3 { pub q: u32, pub when: Time }
#[derive(Serialize)]
pub struct Ex0 { pub a: Time, pub n: u8, pub b: Time }
#[derive(Serialize)]
pub struct Ex1 { pub a: Time, pub n: u16, pub b: Time }
#[derive(Serialize)]
pub struct Ex2 { pub a: Time, pub n: u32, pub b: Time }
#[derive(Serialize)]
pub struct Ex3 { pub a: Time, pub n: u64, pub b: Time }
#[derive(Serialize)]
pub struct Ex4 { pub a: Time, pub n: u8, pub b: Time }
#[derive(Serialize)]
pub struct Ex5 { pub a: Time, pub n: u16, pub b: Time }
#[derive(Serialize)]
pub struct Ex6 { pub a: Time, pub n: u32, pub b: Time }
#[derive(Serialize)]
pub struct Ex7 { pub a: Time, pub n: u64, pub b: Time }
#[derive(Serialize)]
pub struct Ex8 { pub a: Time, pub n: u8, pub b: Time }
#[derive(Serialize)]
pub struct Ex9 { pub a: Time, pub n: u16, pub b: Time }


#[derive(Serialize)]
pub struct UserState { pub a: u64, pub b: u64 }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentData { pub child_addresses: BTreeSet<H160> }

#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship { Normal, Child, Parent(ParentData) }

#[derive(Serialize, Clone, Copy)]
pub enum S { D, U }

#[derive(Serialize)]
pub struct Vault {
    pub name: String,
    pub description: String,
    pub create_time: Time,
    pub vault_user: H160,
    pub leader: H160,
    pub user_states: HashMap<H160, UserState, BuildHasherDefault<Fx>>,
    pub leader_commission: f64,
    pub is_closed: bool,
    pub lockup_duration: Secs,
    pub allow_deposits: bool,
    pub relationship: VaultRelationship,
    pub always_close_on_withdraw: bool,
    pub s: S,
}

fn mk(n: usize) -> Vault {
    let mut us = HashMap::default();
    us.insert(H160::repeat_byte(n as u8), UserState { a: n as u64, b: n as u64 });
    let mut set = BTreeSet::new();
    set.insert(H160::repeat_byte(1));
    Vault {
        name: n.to_string(), description: String::new(), create_time: Time(chrono::DateTime::from_timestamp(n as i64, 0).unwrap().naive_utc()),
        vault_user: H160::repeat_byte(2), leader: H160::repeat_byte(3), user_states: us,
        leader_commission: 0.1, is_closed: n == 3, lockup_duration: Secs(86400.0), allow_deposits: n == 2,
        relationship: match n % 3 { 0 => VaultRelationship::Normal, 1 => VaultRelationship::Child, _ => VaultRelationship::Parent(ParentData { child_addresses: set }) },
        always_close_on_withdraw: n == 5, s: if n == 7 { S::U } else { S::D },
    }
}

#[inline(never)]
pub fn count_set(s: &BTreeSet<H160>) -> usize { let mut n = 0; for a in s.iter() { n += a.0[0] as usize; } n }
#[inline(never)]
pub fn first_set(s: &BTreeSet<H160>) -> Option<H160> { s.iter().next().copied() }
#[inline(never)]
pub fn any_set(s: &BTreeSet<H160>, x: u8) -> bool { s.iter().any(|a| a.0[1] == x) }
#[derive(Serialize)]
pub struct Sets { pub a: BTreeSet<H160>, pub b: Vec<H160>, pub c: BTreeSet<u64> }

struct UnkF;
impl serde::Serialize for UnkF {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { use serde::ser::SerializeMap; let m = s.serialize_map(None)?; m.end() }
}
#[inline(never)]
fn ser_unknown() -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    serde::Serialize::serialize(&UnkF, &mut s).unwrap();
    s.into_inner()
}
fn to_owned_named<T: serde::Serialize>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).unwrap();
    s.into_inner()
}
fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 { return; }
    let k = std::hint::black_box(n);
    let mut a1: Vec<u64> = Vec::new(); a1.reserve(k); a1.push(k as u64);
    let mut a2: Vec<u32> = Vec::new(); a2.reserve(k); a2.push(k as u32);
    let mut a3: Vec<[u8; 3]> = Vec::new(); a3.reserve(k); a3.push([k as u8; 3]);
    let mut a4: Vec<u16> = Vec::new(); a4.reserve(k); a4.push(k as u16);
    println!("{} {} {} {}", a1.len(), a2.len(), a3.len(), a4.len());
    let v = mk(n);
    println!("{}", ser_unknown().len());
    let b1 = rmp_serde::to_vec_named(&v).unwrap();
    let b2 = Vec::<u8>::new();
    let mut ss = BTreeSet::new(); ss.insert(H160::repeat_byte(k as u8));
    println!("{} {:?} {}", count_set(&ss), first_set(&ss).is_some(), any_set(&ss, k as u8));
    let st = Sets { a: ss.clone(), b: ss.iter().copied().collect(), c: (0..k as u64).collect() };
    println!("{}", rmp_serde::to_vec_named(&st).unwrap().len());
    println!("{} {}", to_owned_named(&st).len(), to_owned_named(&v).len());
    let ow = sets::Owned { child_addresses: ss.clone(), other: ss.clone() };
    println!("{} {}", sets::ser_owned(&ow).len(), sets::ser_set(&ss).len());
    let vs: Vec<Vault> = (0..n).map(mk).collect();
    let b3 = rmp_serde::to_vec_named(&vs).unwrap();
    let b4 = Vec::<u8>::new();
    let t = |i: usize| Time(chrono::DateTime::from_timestamp(i as i64, 7).unwrap().naive_utc());
    let e1 = Ev1 { t: t(k), x: 4 };
    let e2 = Ev2 { a: t(k + 1), b: t(k + 2), c: String::new() };
    let e3 = Ev3 { q: 5, when: t(k + 3) };
    let c1 = rmp_serde::to_vec_named(&e1).unwrap().len() + rmp_serde::to_vec(&e1).unwrap().len();
    let c2 = rmp_serde::to_vec_named(&e2).unwrap().len() + rmp_serde::to_vec(&e2).unwrap().len();
    let c3 = rmp_serde::to_vec_named(&e3).unwrap().len() + rmp_serde::to_vec(&e3).unwrap().len();
    println!("{} {} {}", c1, c2, c3);
    let x0 = Ex0 { a: t(k + 0), n: 0, b: t(k) };
    let c10 = rmp_serde::to_vec_named(&x0).unwrap().len() + rmp_serde::to_vec(&x0).unwrap().len();
    println!("{}", c10);
    let x1 = Ex1 { a: t(k + 1), n: 1, b: t(k) };
    let c11 = rmp_serde::to_vec_named(&x1).unwrap().len() + rmp_serde::to_vec(&x1).unwrap().len();
    println!("{}", c11);
    let x2 = Ex2 { a: t(k + 2), n: 2, b: t(k) };
    let c12 = rmp_serde::to_vec_named(&x2).unwrap().len() + rmp_serde::to_vec(&x2).unwrap().len();
    println!("{}", c12);
    let x3 = Ex3 { a: t(k + 3), n: 3, b: t(k) };
    let c13 = rmp_serde::to_vec_named(&x3).unwrap().len() + rmp_serde::to_vec(&x3).unwrap().len();
    println!("{}", c13);
    let x4 = Ex4 { a: t(k + 4), n: 4, b: t(k) };
    let c14 = rmp_serde::to_vec_named(&x4).unwrap().len() + rmp_serde::to_vec(&x4).unwrap().len();
    println!("{}", c14);
    let x5 = Ex5 { a: t(k + 5), n: 5, b: t(k) };
    let c15 = rmp_serde::to_vec_named(&x5).unwrap().len() + rmp_serde::to_vec(&x5).unwrap().len();
    println!("{}", c15);
    let x6 = Ex6 { a: t(k + 6), n: 6, b: t(k) };
    let c16 = rmp_serde::to_vec_named(&x6).unwrap().len() + rmp_serde::to_vec(&x6).unwrap().len();
    println!("{}", c16);
    let x7 = Ex7 { a: t(k + 7), n: 7, b: t(k) };
    let c17 = rmp_serde::to_vec_named(&x7).unwrap().len() + rmp_serde::to_vec(&x7).unwrap().len();
    println!("{}", c17);
    let x8 = Ex8 { a: t(k + 8), n: 8, b: t(k) };
    let c18 = rmp_serde::to_vec_named(&x8).unwrap().len() + rmp_serde::to_vec(&x8).unwrap().len();
    println!("{}", c18);
    let x9 = Ex9 { a: t(k + 9), n: 9, b: t(k) };
    let c19 = rmp_serde::to_vec_named(&x9).unwrap().len() + rmp_serde::to_vec(&x9).unwrap().len();
    println!("{}", c19);

    println!("{} {} {} {}", b1.len(), b2.len(), b3.len(), b4.len());
}
