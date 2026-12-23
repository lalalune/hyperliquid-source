//! Asset lookups of the spot markets (node file l1/src/spot_meta.rs) and the record parts that use them.
use super::book::{self, Done, RawFill, SideW, Users, Wide};
use super::perp::{Row, POW};
use super::{long, opaque, Address, Level};
use std::{cell::Cell, mem::MaybeUninit};

/// A market: base token, quote token.
#[repr(C)] pub struct Pair { tokens: [usize; 2], rest: [u64; 2] }
#[repr(C)] pub struct Token { head: [u8; 72], sz_decimals: u8, wei_decimals: u8, tail: [u8; 270] }
#[repr(C)] pub struct Outcomes([u64; 27]);
#[repr(C)] pub struct Meta { pairs: Vec<Pair>, tokens: Vec<Token>, pad: [u64; 3], outcomes: Outcomes }
#[derive(Clone, Copy)] #[repr(u8)] pub enum Half { First, Second }
#[derive(Clone, Copy)] #[repr(u8)] pub enum Miss { Two = 2, Four = 4 }
const OUTCOME: u64 = 100_000_000;

/// 0x3c087b0: the outcome and its half that a token stands for. Interface only.
#[inline(never)]
pub fn outcome_of(t: &Outcomes, token: usize) -> Result<Option<(u64, Half)>, Miss> {
    let mut x = MaybeUninit::uninit();
    opaque(&raw const *t as *const u8);
    opaque(token as *const u8);
    opaque(x.as_mut_ptr() as *const u8);
    // SAFETY: never run.
    unsafe { x.assume_init() }
}
#[inline]
fn add(a: u64, b: u64) -> u64 {
    let (sum, over) = a.overflowing_add(b);
    if over { a.saturating_add(b) } else { sum }
}
/// The name of an asset.
pub struct Name(pub String);
/// 0x46aa470
pub fn label<M>(asset: u64) -> Name {
    if asset == 0 { return Name("PURR/USDC".into()) }
    let text = if asset < OUTCOME { format!("{}{}", '@', asset) } else { format!("{}{}", '#', asset - OUTCOME) };
    Name(text)
}
#[inline]
fn at(tokens: &[Token], token: usize) -> &Token { tokens.get(token).unwrap() }
impl Meta {
    #[inline]
    fn token(&self, token: usize) -> &Token { at(&self.tokens, token) }
    /// Quote wei decimals minus base size decimals. RE-004-i3908-b5-prices-at-precision takes the slice first; see README.
    #[inline]
    fn px_decimals(&self, asset: u64) -> u8 {
        let pair = &self.pairs[asset as usize];
        let [base, quote] = pair.tokens;
        let tokens = &self.tokens[..];
        let wei_decimals = at(tokens, quote).wei_decimals;
        wei_decimals - at(tokens, base).sz_decimals
    }
    /// 0x45274c0
    pub fn name_of(asset: u64, t: &Meta) -> Name {
        let token = t.pairs[asset as usize].tokens[0];
        let asset = if let Ok(Some((outcome, half))) = outcome_of(&t.outcomes, token) {
            add(add(outcome.saturating_mul(10), half as u64), OUTCOME)
        } else { asset };
        label::<()>(asset)
    }
    #[inline] pub fn name(&self, asset: u64) -> Name { Self::name_of(asset, self) }
    #[inline] pub fn px(&self, px: u64, asset: u64) -> f64 { px_to_f64::<()>(px, asset, self) }
    #[inline] pub fn level(&self, level: book::Level, asset: u64) -> Level {
        match level {
            book::Level::New(id, sz) => Level::New(id, sz_to_f64::<()>(sz, asset, self)),
            book::Level::Update(a, b) => Level::Update(sz_to_f64::<()>(a, asset, self), sz_to_f64::<()>(b, asset, self)),
            book::Level::Remove => Level::Remove,
        }
    }
}
/// 0x50be9e0
pub fn px_to_f64<M>(px: u64, asset: u64, meta: &Meta) -> f64 {
    let decimals = meta.px_decimals(asset);
    px as f64 / POW[decimals as usize]
}
/// 0x50bebc0
pub fn sz_to_f64<M>(sz: u64, asset: u64, meta: &Meta) -> f64 {
    if sz == 0 { return 0.0 }
    let decimals = meta.token(meta.pairs[asset as usize].tokens[0]).sz_decimals;
    sz as f64 / POW[decimals as usize]
}
/// 0x50ea210: only the interface is modelled here; RE-004-spot-scale-115 has the body.
pub fn scale<M>([a, b]: [SideW; 2], index: &Cell<u64>, meta: &Meta) -> [Row; 2] {
    #[inline]
    fn make<M>(r: SideW, index: &Cell<u64>, meta: &Meta) -> Row {
        let (id, twap_id) = (r.id, r.twap);
        let amount = if let Some([x, _]) = r.start { let t = meta.token(meta.pairs[index.get() as usize].tokens[0]); x as f64 / POW[t.wei_decimals as usize] } else { 0.0 };
        Row { twap_id, amount, id, address: r.user, key: r.key }
    }
    let x = make::<M>(a, index, meta);
    let y = make::<M>(b, index, meta);
    [x, y]
}
/// 0x545eaf0: interface only.
pub fn fill<M>(d: &Done<Wide>, meta: &Meta, users: &Users) -> (Address, RawFill) {
    let mut x = MaybeUninit::uninit();
    long(&raw const *d as *const u8);
    long(&raw const *d as *const u8);
    long(&raw const *d as *const u8);
    long(&raw const *d as *const u8);
    opaque(&raw const *meta as *const u8);
    opaque(&raw const *users as *const u8);
    opaque(x.as_mut_ptr() as *const u8);
    // SAFETY: never run.
    unsafe { x.assume_init() }
}
/// Two more callers of the label, as in the node (0x2c6eed0 and 0x2c6f0b0), so that it stays out of line.
pub mod users {
    #[inline(never)] pub fn first(asset: u64) -> super::Name { super::label::<()>(asset) }
    #[inline(never)] pub fn second(asset: &u64) -> super::Name { super::label::<()>(*asset + 1) }
}
