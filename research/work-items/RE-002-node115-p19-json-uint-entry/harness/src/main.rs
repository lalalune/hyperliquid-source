//! p19 layout stand-in: serde_json 1.0.154 Compound::serialize_entry with a one-word !Freeze value holding &ruint::Uint (MIT).
use serde::{Serialize, Serializer};
use ruint::Uint;
use std::cell::UnsafeCell;
pub type U64 = Uint<64, 1>;
pub type U128 = Uint<128, 2>;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Stand-in for the unidentified #115 value type: one word, not Freeze, serializes the referenced Uint.
pub struct Uc<'a, T>(pub UnsafeCell<&'a T>);
impl<'a, T: Serialize> Serialize for Uc<'a, T> { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { unsafe { (*self.0.get()).serialize(s) } } }
pub struct Disp(pub u64);
impl std::fmt::Display for Disp { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "d{}", self.0) } }
impl Serialize for Disp { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(self) } }
#[inline(never)]
pub fn grow(n: usize) -> (Vec<u64>, Vec<u32>, Vec<[u8; 24]>) { let mut a = Vec::new(); let mut b = Vec::new(); let mut c = Vec::new(); a.reserve(n); b.reserve(n * 3); c.reserve(n * 5); for i in 0..n { a.push(i as u64); b.push(i as u32); c.push([i as u8; 24]); } (a, b, c) }
#[derive(Serialize)]
pub struct S30<'a> { pub alpha_30: Uc<'a, U64>, pub beta_30: Uc<'a, U128>, pub gamma_30: Uc<'a, Option<U64>>, pub delta_30: Uc<'a, U64>, pub epsilon_30: Uc<'a, U128>, pub zeta_30: Uc<'a, Option<U64>>, pub eta_30: Uc<'a, U64>, pub theta_30: Uc<'a, U128> }
#[derive(Serialize)]
pub struct S31<'a> { pub alpha_31: Uc<'a, U128>, pub beta_31: Uc<'a, Option<U64>>, pub gamma_31: Uc<'a, U64>, pub delta_31: Uc<'a, U128>, pub epsilon_31: Uc<'a, Option<U64>>, pub zeta_31: Uc<'a, U64>, pub eta_31: Uc<'a, U128>, pub theta_31: Uc<'a, Option<U64>> }
#[derive(Serialize)]
pub struct S32<'a> { pub alpha_32: Uc<'a, Option<U64>>, pub beta_32: Uc<'a, U64>, pub gamma_32: Uc<'a, U128>, pub delta_32: Uc<'a, Option<U64>>, pub epsilon_32: Uc<'a, U64>, pub zeta_32: Uc<'a, U128>, pub eta_32: Uc<'a, Option<U64>>, pub theta_32: Uc<'a, U64> }
#[derive(Serialize)]
pub struct S33<'a> { pub alpha_33: Uc<'a, U64>, pub beta_33: Uc<'a, U128>, pub gamma_33: Uc<'a, Option<U64>>, pub delta_33: Uc<'a, U64>, pub epsilon_33: Uc<'a, U128>, pub zeta_33: Uc<'a, Option<U64>>, pub eta_33: Uc<'a, U64>, pub theta_33: Uc<'a, U128> }
#[derive(Serialize)]
pub struct S34<'a> { pub alpha_34: Uc<'a, U128>, pub beta_34: Uc<'a, Option<U64>>, pub gamma_34: Uc<'a, U64>, pub delta_34: Uc<'a, U128>, pub epsilon_34: Uc<'a, Option<U64>>, pub zeta_34: Uc<'a, U64>, pub eta_34: Uc<'a, U128>, pub theta_34: Uc<'a, Option<U64>> }
#[derive(Serialize)]
pub struct S35<'a> { pub alpha_35: Uc<'a, Option<U64>>, pub beta_35: Uc<'a, U64>, pub gamma_35: Uc<'a, U128>, pub delta_35: Uc<'a, Option<U64>>, pub epsilon_35: Uc<'a, U64>, pub zeta_35: Uc<'a, U128>, pub eta_35: Uc<'a, Option<U64>>, pub theta_35: Uc<'a, U64> }
#[derive(Serialize)]
pub struct S36<'a> { pub alpha_36: Uc<'a, U64>, pub beta_36: Uc<'a, U128>, pub gamma_36: Uc<'a, Option<U64>>, pub delta_36: Uc<'a, U64>, pub epsilon_36: Uc<'a, U128>, pub zeta_36: Uc<'a, Option<U64>>, pub eta_36: Uc<'a, U64>, pub theta_36: Uc<'a, U128> }
#[derive(Serialize)]
pub struct S37<'a> { pub alpha_37: Uc<'a, U128>, pub beta_37: Uc<'a, Option<U64>>, pub gamma_37: Uc<'a, U64>, pub delta_37: Uc<'a, U128>, pub epsilon_37: Uc<'a, Option<U64>>, pub zeta_37: Uc<'a, U64>, pub eta_37: Uc<'a, U128>, pub theta_37: Uc<'a, Option<U64>> }
#[derive(Serialize)]
pub struct S38<'a> { pub alpha_38: Uc<'a, Option<U64>>, pub beta_38: Uc<'a, U64>, pub gamma_38: Uc<'a, U128>, pub delta_38: Uc<'a, Option<U64>>, pub epsilon_38: Uc<'a, U64>, pub zeta_38: Uc<'a, U128>, pub eta_38: Uc<'a, Option<U64>>, pub theta_38: Uc<'a, U64> }

fn main() {
    let n = std::env::args().count();
    let u = U64::from(n as u64); let w = U128::from(n as u64); let o = Some(u);
    println!("{}", serde_json::to_string(&S30 { alpha_30: Uc(UnsafeCell::new(&u)), beta_30: Uc(UnsafeCell::new(&w)), gamma_30: Uc(UnsafeCell::new(&o)), delta_30: Uc(UnsafeCell::new(&u)), epsilon_30: Uc(UnsafeCell::new(&w)), zeta_30: Uc(UnsafeCell::new(&o)), eta_30: Uc(UnsafeCell::new(&u)), theta_30: Uc(UnsafeCell::new(&w)) }).unwrap());
    println!("{}", serde_json::to_string(&S31 { alpha_31: Uc(UnsafeCell::new(&w)), beta_31: Uc(UnsafeCell::new(&o)), gamma_31: Uc(UnsafeCell::new(&u)), delta_31: Uc(UnsafeCell::new(&w)), epsilon_31: Uc(UnsafeCell::new(&o)), zeta_31: Uc(UnsafeCell::new(&u)), eta_31: Uc(UnsafeCell::new(&w)), theta_31: Uc(UnsafeCell::new(&o)) }).unwrap());
    println!("{}", serde_json::to_string(&S32 { alpha_32: Uc(UnsafeCell::new(&o)), beta_32: Uc(UnsafeCell::new(&u)), gamma_32: Uc(UnsafeCell::new(&w)), delta_32: Uc(UnsafeCell::new(&o)), epsilon_32: Uc(UnsafeCell::new(&u)), zeta_32: Uc(UnsafeCell::new(&w)), eta_32: Uc(UnsafeCell::new(&o)), theta_32: Uc(UnsafeCell::new(&u)) }).unwrap());
    println!("{}", serde_json::to_string(&S33 { alpha_33: Uc(UnsafeCell::new(&u)), beta_33: Uc(UnsafeCell::new(&w)), gamma_33: Uc(UnsafeCell::new(&o)), delta_33: Uc(UnsafeCell::new(&u)), epsilon_33: Uc(UnsafeCell::new(&w)), zeta_33: Uc(UnsafeCell::new(&o)), eta_33: Uc(UnsafeCell::new(&u)), theta_33: Uc(UnsafeCell::new(&w)) }).unwrap());
    println!("{}", serde_json::to_string(&S34 { alpha_34: Uc(UnsafeCell::new(&w)), beta_34: Uc(UnsafeCell::new(&o)), gamma_34: Uc(UnsafeCell::new(&u)), delta_34: Uc(UnsafeCell::new(&w)), epsilon_34: Uc(UnsafeCell::new(&o)), zeta_34: Uc(UnsafeCell::new(&u)), eta_34: Uc(UnsafeCell::new(&w)), theta_34: Uc(UnsafeCell::new(&o)) }).unwrap());
    println!("{}", serde_json::to_string(&S35 { alpha_35: Uc(UnsafeCell::new(&o)), beta_35: Uc(UnsafeCell::new(&u)), gamma_35: Uc(UnsafeCell::new(&w)), delta_35: Uc(UnsafeCell::new(&o)), epsilon_35: Uc(UnsafeCell::new(&u)), zeta_35: Uc(UnsafeCell::new(&w)), eta_35: Uc(UnsafeCell::new(&o)), theta_35: Uc(UnsafeCell::new(&u)) }).unwrap());
    println!("{}", serde_json::to_string(&S36 { alpha_36: Uc(UnsafeCell::new(&u)), beta_36: Uc(UnsafeCell::new(&w)), gamma_36: Uc(UnsafeCell::new(&o)), delta_36: Uc(UnsafeCell::new(&u)), epsilon_36: Uc(UnsafeCell::new(&w)), zeta_36: Uc(UnsafeCell::new(&o)), eta_36: Uc(UnsafeCell::new(&u)), theta_36: Uc(UnsafeCell::new(&w)) }).unwrap());
    println!("{}", serde_json::to_string(&S37 { alpha_37: Uc(UnsafeCell::new(&w)), beta_37: Uc(UnsafeCell::new(&o)), gamma_37: Uc(UnsafeCell::new(&u)), delta_37: Uc(UnsafeCell::new(&w)), epsilon_37: Uc(UnsafeCell::new(&o)), zeta_37: Uc(UnsafeCell::new(&u)), eta_37: Uc(UnsafeCell::new(&w)), theta_37: Uc(UnsafeCell::new(&o)) }).unwrap());
    println!("{}", serde_json::to_string(&S38 { alpha_38: Uc(UnsafeCell::new(&o)), beta_38: Uc(UnsafeCell::new(&u)), gamma_38: Uc(UnsafeCell::new(&w)), delta_38: Uc(UnsafeCell::new(&o)), epsilon_38: Uc(UnsafeCell::new(&u)), zeta_38: Uc(UnsafeCell::new(&w)), eta_38: Uc(UnsafeCell::new(&o)), theta_38: Uc(UnsafeCell::new(&u)) }).unwrap());
    let g = grow(n); println!("{} {} {}", g.0.len(), g.1.len(), g.2.len());
    println!("{}", serde_json::to_string(&Disp(7)).unwrap());
}

