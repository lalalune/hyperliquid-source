// SPDX-License-Identifier: MIT
// Stand-in model of node 115 0x2f145c0 (l1/src/spot_meta.rs per its panic Locations); see README.md.
use chrono::NaiveDateTime;
#[repr(C)]
pub struct Pair { pub base: usize, pub quote: usize, pub a: u64, pub b: u64 }
#[repr(C)]
pub struct Token { pub pad: [u64; 9], pub p2: u8, pub sz_decimals: u8, pub rest: [u8; 0x10e] }
#[repr(C)]
pub struct Meta { pub pairs: Vec<Pair>, pub tokens: Vec<Token> }
pub enum Kind { A(bool), B(bool), C, D, E, F, G, H, I }
extern "Rust" {
    fn pair_name(idx: usize, meta: &Meta) -> String;
    fn kind_name(k: Kind, x: Option<u64>) -> String;
}
const POW10: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 { t[i] = t[i - 1] * 10.0; i += 1; }
    t
};
#[derive(Default)]
pub struct Event {
    pub coin: String,
    pub px: f64,
    pub amount: f64,
    pub b0: bool,
    pub time: u64,
    pub amount2: f64,
    pub kind: String,
    pub z0: f64, pub hash: Hash,
    pub extra: u64,
    pub b1: bool,
    pub cloid: Option<[u8; 16]>,
    pub o0: Option<f64>,
    pub y0: f64, pub y1: u64,
    pub liq: Option<([u8; 20], Method)>,
    pub os: Option<String>,
    pub oa: Option<[u8; 20]>,
    pub o1: Option<u64>,
    pub y2: f64, pub y3: f64, pub y4: u64,
}
impl Meta {











































































    pub fn token(&self, i: usize) -> &Token {
             self.tokens.get(i).unwrap()
    }
}


















































































































































































































































































































































































































































































#[no_mangle]
pub fn spot_event(time: &NaiveDateTime, idx: usize, px: Option<f64>, amount: u64, extra: u64, meta: &Meta) -> Event {
   let base = meta.pairs[idx].base;
    let coin = unsafe { pair_name(idx, meta) };
    let tok = meta.token(base);
    let div = POW10[tok.sz_decimals as usize];
    let ms = time.and_utc().timestamp_millis().max(0) as u64;
    let kind = unsafe { kind_name(Kind::H, Some(0)) };
    let amt = amount as f64 / div;
    let px = px.unwrap_or(0.0);
    Event {
        coin, px, amount: amt, b0: true, time: ms, amount2: amt, kind,
        extra, b1: true, ..Default::default()
    }
}

#[derive(Clone, Copy)]
pub enum Method { Market, Backstop }
pub struct Liquidation { pub liquidated_user: Option<[u8; 20]>, pub mark_px: f64, pub method: Method }
pub struct Record {
    pub coin: String, pub px: f64, pub amount: f64, pub b0: bool, pub time: u64, pub amount2: f64,
    pub kind: String,
    pub z0: f64, pub hash: Hash,
    pub extra: u64, pub b1: bool, pub y0: f64, pub y2: f64, pub y1: u64, pub cloid: Option<[u8; 16]>,
    pub liquidation: Option<Liquidation>, pub token: String, pub bz: bool,
    pub o0: Option<f64>, pub y3: f64, pub w: f64, pub o1: Option<u64>,
}
#[no_mangle]
pub fn record_from(ev: &Event) -> Record {
    let liquidation = if let Some((user, method)) = ev.liq {
        Some(Liquidation { liquidated_user: Some(user), mark_px: ev.o0.unwrap_or(0.0), method })
    } else if let Some(v) = ev.o0 {
        Some(Liquidation { liquidated_user: None, mark_px: v, method: Method::Market })
    } else if ev.kind.starts_with("Liquidated Cross") || ev.kind.starts_with("Liquidated Isolated") {
        Some(Liquidation { liquidated_user: None, mark_px: ev.px, method: Method::Backstop })
    } else {
        None
    };
    Record {
        coin: ev.coin.clone(),
        px: ev.px, amount: ev.amount, b0: ev.b0, time: ev.time, amount2: ev.amount2,
        kind: ev.kind.clone(),
        z0: ev.z0, hash: ev.hash, extra: ev.extra, b1: ev.b1, y0: ev.y0, y2: ev.y2, y1: ev.y1, cloid: ev.cloid,
        liquidation, token: ev.os.clone().unwrap_or_else(|| "USDC".to_string()),
        bz: false, o0: None, y3: ev.y3, w: 0.0, o1: None,
    }
}

#[derive(Clone, Copy)]
pub struct Hash(pub [u8; 32]);
impl Hash {
    pub const ZERO: Hash = Hash([0; 32]);
}
impl Default for Hash {
    fn default() -> Hash {
        Hash::ZERO
    }
}
