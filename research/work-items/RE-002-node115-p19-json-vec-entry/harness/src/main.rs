//! p19 harness: serde_json 1.0.154 Compound::serialize_entry with Vec<T> values, T::serialize out of line (MIT).
use serde::{Serialize, Serializer};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Disp(pub u64);
impl std::fmt::Display for Disp { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "d{}", self.0) } }
impl Serialize for Disp { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(self) } }
#[inline(never)]
pub fn grow(n: usize) -> (Vec<u64>, Vec<u32>, Vec<[u8; 24]>) { let mut a = Vec::new(); let mut b = Vec::new(); let mut c = Vec::new(); a.reserve(n); b.reserve(n * 3); c.reserve(n * 5); for i in 0..n { a.push(i as u64); b.push(i as u32); c.push([i as u8; 24]); } (a, b, c) }
pub struct E296(pub [u64; 37]);
impl Serialize for E296 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if std::hint::black_box(self.0[1]) == 0x5a5a { return Err(serde::ser::Error::custom("E296")); } self.0[0].serialize(s) }
}
pub struct E304(pub [u64; 38]);
impl Serialize for E304 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if std::hint::black_box(self.0[1]) == 0x5a5a { return Err(serde::ser::Error::custom("E304")); } self.0[0].serialize(s) }
}
pub struct E288(pub [u64; 36]);
impl Serialize for E288 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if std::hint::black_box(self.0[1]) == 0x5a5a { return Err(serde::ser::Error::custom("E288")); } self.0[0].serialize(s) }
}
pub struct E232(pub [u64; 29]);
impl Serialize for E232 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if std::hint::black_box(self.0[1]) == 0x5a5a { return Err(serde::ser::Error::custom("E232")); } self.0[0].serialize(s) }
}
pub struct E248(pub [u64; 31]);
impl Serialize for E248 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if std::hint::black_box(self.0[1]) == 0x5a5a { return Err(serde::ser::Error::custom("E248")); } self.0[0].serialize(s) }
}
#[derive(Serialize)]
pub struct V0 { pub alpha_0: Vec<E296>, pub beta_0: Vec<E304>, pub gamma_0: Vec<E288>, pub delta_0: Vec<E232>, pub epsilon_0: Vec<E248>, pub zeta_0: Vec<E296> }
#[derive(Serialize)]
pub struct V1 { pub alpha_1: Vec<E304>, pub beta_1: Vec<E288>, pub gamma_1: Vec<E232>, pub delta_1: Vec<E248>, pub epsilon_1: Vec<E296>, pub zeta_1: Vec<E304> }
#[derive(Serialize)]
pub struct V2 { pub alpha_2: Vec<E288>, pub beta_2: Vec<E232>, pub gamma_2: Vec<E248>, pub delta_2: Vec<E296>, pub epsilon_2: Vec<E304>, pub zeta_2: Vec<E288> }
#[derive(Serialize)]
pub struct V3 { pub alpha_3: Vec<E232>, pub beta_3: Vec<E248>, pub gamma_3: Vec<E296>, pub delta_3: Vec<E304>, pub epsilon_3: Vec<E288>, pub zeta_3: Vec<E232> }
#[derive(Serialize)]
pub struct V4 { pub alpha_4: Vec<E248>, pub beta_4: Vec<E296>, pub gamma_4: Vec<E304>, pub delta_4: Vec<E288>, pub epsilon_4: Vec<E232>, pub zeta_4: Vec<E248> }
#[derive(Serialize)]
pub struct V5 { pub alpha_5: Vec<E296>, pub beta_5: Vec<E304>, pub gamma_5: Vec<E288>, pub delta_5: Vec<E232>, pub epsilon_5: Vec<E248>, pub zeta_5: Vec<E296> }
#[derive(Serialize)]
pub struct V6 { pub alpha_6: Vec<E304>, pub beta_6: Vec<E288>, pub gamma_6: Vec<E232>, pub delta_6: Vec<E248>, pub epsilon_6: Vec<E296>, pub zeta_6: Vec<E304> }
#[derive(Serialize)]
pub struct V7 { pub alpha_7: Vec<E288>, pub beta_7: Vec<E232>, pub gamma_7: Vec<E248>, pub delta_7: Vec<E296>, pub epsilon_7: Vec<E304>, pub zeta_7: Vec<E288> }
#[derive(Serialize)]
pub struct V8 { pub alpha_8: Vec<E232>, pub beta_8: Vec<E248>, pub gamma_8: Vec<E296>, pub delta_8: Vec<E304>, pub epsilon_8: Vec<E288>, pub zeta_8: Vec<E232> }
#[derive(Serialize)]
pub struct V9 { pub alpha_9: Vec<E248>, pub beta_9: Vec<E296>, pub gamma_9: Vec<E304>, pub delta_9: Vec<E288>, pub epsilon_9: Vec<E232>, pub zeta_9: Vec<E248> }

fn main() {
    let n = std::env::args().count();
    println!("{}", serde_json::to_string(&V0 { alpha_0: (0..n).map(|i| E296([i as u64; 37])).collect(), beta_0: (0..n).map(|i| E304([i as u64; 38])).collect(), gamma_0: (0..n).map(|i| E288([i as u64; 36])).collect(), delta_0: (0..n).map(|i| E232([i as u64; 29])).collect(), epsilon_0: (0..n).map(|i| E248([i as u64; 31])).collect(), zeta_0: (0..n).map(|i| E296([i as u64; 37])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V1 { alpha_1: (0..n).map(|i| E304([i as u64; 38])).collect(), beta_1: (0..n).map(|i| E288([i as u64; 36])).collect(), gamma_1: (0..n).map(|i| E232([i as u64; 29])).collect(), delta_1: (0..n).map(|i| E248([i as u64; 31])).collect(), epsilon_1: (0..n).map(|i| E296([i as u64; 37])).collect(), zeta_1: (0..n).map(|i| E304([i as u64; 38])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V2 { alpha_2: (0..n).map(|i| E288([i as u64; 36])).collect(), beta_2: (0..n).map(|i| E232([i as u64; 29])).collect(), gamma_2: (0..n).map(|i| E248([i as u64; 31])).collect(), delta_2: (0..n).map(|i| E296([i as u64; 37])).collect(), epsilon_2: (0..n).map(|i| E304([i as u64; 38])).collect(), zeta_2: (0..n).map(|i| E288([i as u64; 36])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V3 { alpha_3: (0..n).map(|i| E232([i as u64; 29])).collect(), beta_3: (0..n).map(|i| E248([i as u64; 31])).collect(), gamma_3: (0..n).map(|i| E296([i as u64; 37])).collect(), delta_3: (0..n).map(|i| E304([i as u64; 38])).collect(), epsilon_3: (0..n).map(|i| E288([i as u64; 36])).collect(), zeta_3: (0..n).map(|i| E232([i as u64; 29])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V4 { alpha_4: (0..n).map(|i| E248([i as u64; 31])).collect(), beta_4: (0..n).map(|i| E296([i as u64; 37])).collect(), gamma_4: (0..n).map(|i| E304([i as u64; 38])).collect(), delta_4: (0..n).map(|i| E288([i as u64; 36])).collect(), epsilon_4: (0..n).map(|i| E232([i as u64; 29])).collect(), zeta_4: (0..n).map(|i| E248([i as u64; 31])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V5 { alpha_5: (0..n).map(|i| E296([i as u64; 37])).collect(), beta_5: (0..n).map(|i| E304([i as u64; 38])).collect(), gamma_5: (0..n).map(|i| E288([i as u64; 36])).collect(), delta_5: (0..n).map(|i| E232([i as u64; 29])).collect(), epsilon_5: (0..n).map(|i| E248([i as u64; 31])).collect(), zeta_5: (0..n).map(|i| E296([i as u64; 37])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V6 { alpha_6: (0..n).map(|i| E304([i as u64; 38])).collect(), beta_6: (0..n).map(|i| E288([i as u64; 36])).collect(), gamma_6: (0..n).map(|i| E232([i as u64; 29])).collect(), delta_6: (0..n).map(|i| E248([i as u64; 31])).collect(), epsilon_6: (0..n).map(|i| E296([i as u64; 37])).collect(), zeta_6: (0..n).map(|i| E304([i as u64; 38])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V7 { alpha_7: (0..n).map(|i| E288([i as u64; 36])).collect(), beta_7: (0..n).map(|i| E232([i as u64; 29])).collect(), gamma_7: (0..n).map(|i| E248([i as u64; 31])).collect(), delta_7: (0..n).map(|i| E296([i as u64; 37])).collect(), epsilon_7: (0..n).map(|i| E304([i as u64; 38])).collect(), zeta_7: (0..n).map(|i| E288([i as u64; 36])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V8 { alpha_8: (0..n).map(|i| E232([i as u64; 29])).collect(), beta_8: (0..n).map(|i| E248([i as u64; 31])).collect(), gamma_8: (0..n).map(|i| E296([i as u64; 37])).collect(), delta_8: (0..n).map(|i| E304([i as u64; 38])).collect(), epsilon_8: (0..n).map(|i| E288([i as u64; 36])).collect(), zeta_8: (0..n).map(|i| E232([i as u64; 29])).collect() }).unwrap());
    println!("{}", serde_json::to_string(&V9 { alpha_9: (0..n).map(|i| E248([i as u64; 31])).collect(), beta_9: (0..n).map(|i| E296([i as u64; 37])).collect(), gamma_9: (0..n).map(|i| E304([i as u64; 38])).collect(), delta_9: (0..n).map(|i| E288([i as u64; 36])).collect(), epsilon_9: (0..n).map(|i| E232([i as u64; 29])).collect(), zeta_9: (0..n).map(|i| E248([i as u64; 31])).collect() }).unwrap());
    let g = grow(n); println!("{} {} {}", g.0.len(), g.1.len(), g.2.len());
    println!("{}", serde_json::to_string(&Disp(7)).unwrap());
}
