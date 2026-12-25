//! Caller-derived alternatives for mismatched action-wire donors.
//! ShortKind is only a wire-label model. The meaning of s and v is open.
#![forbid(unsafe_code)]
use node115_alt_trading_action_serialize::{
    types::{Nonce, Plain},
    vote_global::User,
};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
pub struct UserNonce {
    pub u: User,
    pub n: Nonce,
}
#[derive(Serialize)]
pub enum TradeSide {
    B,
    A,
}
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ShortKind {
    S,
    V,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeExpiry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_after: Option<Plain<u64>>,
}
fn json<T: Serialize>(x: &T, buf: &mut Vec<u8>) -> serde_json::Result<()> {
    x.serialize(&mut serde_json::Serializer::new(buf))
}
fn drive<T: Serialize>() {
    black_box(json::<T> as fn(_, _) -> _);
    black_box(serde_json::to_vec::<T> as fn(_) -> _);
    black_box(serde_json::to_vec_pretty::<T> as fn(_) -> _);
    black_box(rmp_serde::to_vec_named::<T> as fn(_) -> _);
}
#[cfg(displayed)]
struct Displayed(u64);
#[cfg(displayed)]
impl Serialize for Displayed {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
#[cfg(displayed)]
#[derive(Serialize)]
pub struct OrderView {
    side: TradeSide,
    coin: String,
}
#[cfg(displayed)]
#[derive(Serialize)]
pub struct ShortView {
    s: Option<ShortKind>,
    a: u64,
}

fn main() {
    #[cfg(displayed)]
    {
        drive::<Displayed>();
        drive::<Vec<String>>();
        drive::<(String, u64, String)>();
        drive::<Vec<ShortView>>();
        drive::<Vec<OrderView>>();
    }

    drive::<Vec<(UserNonce, u64)>>();
    drive::<Vec<UserNonce>>();
    drive::<Vec<TradeSide>>();
    drive::<Vec<ShortKind>>();
    drive::<EnvelopeExpiry>();

    #[cfg(displayed)]
    {
        type Map<'a> = serde_json::ser::Serializer<&'a mut Vec<u8>>;
        black_box(<TradeSide as Serialize>::serialize::<&mut Map> as fn(_, _) -> _);
        black_box(<ShortKind as Serialize>::serialize::<&mut Map> as fn(_, _) -> _);
    }
    let mut x: Vec<u64> = black_box(Vec::new());
    x.reserve(black_box(33));
    black_box(x);
    let mut y: Vec<[u8; 37]> = black_box(Vec::new());
    y.reserve(black_box(3));
    black_box(y);
}
