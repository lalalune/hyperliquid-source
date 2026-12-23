use serde::Serialize;
#[derive(Serialize, Clone, Copy)]
pub struct NoopAux;
#[derive(Serialize)]
pub struct Locus { pub ctx: u64, pub cls: Vec<u64>, pub msc: String, pub aux: NoopAux }
#[derive(Serialize)]
pub struct Other { pub a: u32, pub aux: NoopAux }
#[derive(Serialize)]
pub struct Many { pub a: u64, pub b: i64, pub c: u32, pub d: bool, pub e: f64, pub f: String, pub g: Option<u64>, pub h: Vec<String>,
    pub i: Vec<u64>, pub j: Option<String>, pub k: Vec<u32>, pub l: u8, pub m: u16, pub n: Option<bool>, pub o: Vec<(u64, u64)>, pub p: [u64; 2] }
#[inline(never)]
fn pretty<T: Serialize>(v: &T) -> Vec<u8> { serde_json::to_vec_pretty(v).unwrap_or_default() }
#[inline(never)]
fn compact<T: Serialize>(v: &T) -> Vec<u8> { serde_json::to_vec(v).unwrap_or_default() }
#[inline(never)]
fn value<T: Serialize>(v: &T) -> serde_json::Value { serde_json::to_value(v).unwrap_or_default() }
fn main() {
    let n = std::env::args().count() as u64;
    let l = Locus { ctx: n, cls: vec![n], msc: String::new(), aux: NoopAux };
    std::hint::black_box(pretty(&l));
    std::hint::black_box(compact(&l));
    std::hint::black_box(pretty(&Other { a: n as u32, aux: NoopAux }));
    let m = Many { a: n, b: 1, c: 2, d: true, e: 1.0, f: String::new(), g: None, h: vec![], i: vec![n], j: None, k: vec![], l: 1, m: 2, n: None, o: vec![], p: [n, n] };
    std::hint::black_box(pretty(&m));
    std::hint::black_box(compact(&m));
    std::hint::black_box(value(&m));
}
