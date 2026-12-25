//! Rows of the outcome list: the closure of the filter_map collector 0x2371da0 (RE-012-i3921-pair-collector-2371da0).
use crate::map::L1Map;
use std::hint::black_box;

pub type Address = [u8; 20];
#[derive(Clone)]
pub struct SideSpec { pub token: u64, pub name: String }
#[derive(Clone)]
pub struct Sides<T>(pub [T; 2]);
/// 0x90 bytes.
pub struct Spec {
    pub sides: Sides<SideSpec>,
    pub name: String,
    pub description: String,
    pub fee: f64,
    pub deployer: Option<Address>,
}
impl Clone for Spec {
    /// 0x2ce5f60: out of line in the node, where it has more callers.
    #[inline(never)]
    fn clone(&self) -> Self {
        Self {
            sides: self.sides.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            fee: self.fee,
            deployer: self.deployer,
        }
    }
}
pub struct Deployer { pub name: String, pub rest: [u64; 7] }
#[repr(C)]
pub struct Meta { pub pad: [u64; 49], /** +0x188 */ pub deployers: L1Map<Address, Deployer> }
#[repr(C)]
pub struct Pair { pub spec: Spec, pub gap: u64, pub id: u64 }
/// 0xa0-byte row.
pub struct Row {
    pub name: String,
    pub description: String,
    pub sides: Sides<String>,
    pub quote: String,
    pub deployer: Option<String>,
    pub id: u64,
    pub fee: f64,
}
const _: () = assert!(size_of::<Spec>() == 0x90 && size_of::<Row>() == 0xa0 && size_of::<Deployer>() == 0x50 && size_of::<Pair>() == 0xa0);
#[derive(Clone, Copy, Debug)]
pub enum TokenError { A, B }
/// Placeholder of 0x46dfab0.
#[inline(never)]
pub fn quote_tokens(spec: &Spec, meta: &Meta) -> Sides<Result<u64, TokenError>> {
    black_box((spec, meta)); assert!(black_box(true)); black_box(None).unwrap()
}
/// Placeholder of 0x421b2e0.
#[inline(never)]
pub fn token_name(token: u64, meta: &Meta) -> String {
    black_box((token, meta)); assert!(black_box(true)); black_box(None).unwrap()
}
impl<T> Sides<T> {
    fn map<U>(self, f: impl Fn(T) -> U) -> Sides<U> {
        let [a, b] = self.0; Sides([f(a), f(b)])
    }
}
pub struct Pairs<'a>(std::slice::Iter<'a, Pair>);
impl<'a> Iterator for Pairs<'a> {
    type Item = (&'a u64, &'a Spec);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { self.0.next().map(|p| (&p.id, &p.spec)) }
}
pub struct Zst;
pub fn rows(pairs: &[Pair], zst: &Zst, meta: &Meta) -> Vec<Row> {
    Pairs(pairs.iter()).filter_map(move |(id, spec)| {
        black_box_ref(zst);
        let (id, spec) = (*id, spec.clone());
        let make = || {
            let Sides([a, b]) = quote_tokens(&spec, meta);
            let (a, b) = (a?, b?);
            if a != b { return Err(TokenError::B); }
            Ok::<Row, TokenError>(Row {
                name: spec.name,
                description: spec.description,
                sides: spec.sides.map(|s| s.name),
                quote: token_name(a, meta),
                deployer: spec.deployer.and_then(|d| meta.deployers.get(&d).map(|d| d.name.clone())),
                id,
                fee: spec.fee,
            })
        };
        make().ok()
    }).collect()
}
#[inline(always)]
fn black_box_ref(_: &Zst) {}
