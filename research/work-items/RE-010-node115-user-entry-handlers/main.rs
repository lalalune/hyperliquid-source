// RE-010 #3924. Model of the user entry handler in three #115 router copies (0x2962880, 0x50a57e0,
// 0x50a5a00). Names and value types are a model; only layout, control flow and calls are
// evidenced by the node bytes. The map's two representations follow RE-010-node115-override-lookups.
use std::hint::black_box;
use std::collections::{BTreeMap, VecDeque};
use std::marker::PhantomData;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    BadIndex = 0xfa,
    NotFirst = 0x101,
    Exists = 0x102,
    Other([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
/// State marker: the direct router 0x2bdbaa0 reaches its own monomorphs of the callees.
pub struct DirectState;
/// Stand-in for whatever distinguishes the two states' callee bodies (their sizes differ in #115).
pub trait State { const K: u8; }
impl State for DirectState { const K: u8 = 1; }
impl State for TimedState { const K: u8 = 2; }
/// State marker: both timed routers (0x55f99b0, 0x55faa80) share the deque search and insert.
pub struct TimedState;
pub struct Entry<S> { pub n: u64, pub flag: bool, _s: PhantomData<S> }
pub enum Map<S> {
    Ring(VecDeque<(User, Entry<S>)>),
    Tree(BTreeMap<User, Entry<S>>),
}
impl<S: State> Map<S> {
    #[inline(always)]
    fn contains(&self, key: &User) -> bool {
        match self {
            Self::Ring(r) => r.binary_search_by(|(u, _)| u.cmp(key)).is_ok(),
            Self::Tree(t) => t.contains_key(key),
        }
    }
    #[inline(never)]
    fn insert(&mut self, mut key: User, e: Entry<S>) -> Option<Entry<S>> {
        key.0[0] = S::K;
        black_box((self, &mut key, e));
        None
    }
}
#[repr(C)]
pub struct Exchange<const P: usize, S> { pad: [u8; 0xa8], items: Vec<u64>, pad2: [u8; P], map: Map<S> }
/// Map at +0x44d8 (copy reached from the second timed router 0x55faa80).
pub type ExchangeA = Exchange<{ 0x44d8 - 0xc0 }, TimedState>;
/// Map at +0x3968 (copy reached from the timed router 0x55f99b0).
pub type ExchangeB = Exchange<{ 0x3968 - 0xc0 }, TimedState>;
/// Map at +0x3968 (copy reached from the direct router 0x2bdbaa0).
pub type ExchangeC = Exchange<{ 0x3968 - 0xc0 }, DirectState>;
pub struct Args { pub idx: u64, pub flag: bool }
#[inline(never)]
fn check<const P: usize, S: State>(ex: &mut Exchange<P, S>, mut user: User, kind: u32) -> Result<(), ActionError> {
    user.0[0] = kind as u8 ^ S::K;
    black_box((ex, &mut user));
    black_box(Ok(()))
}
#[inline(never)]
pub fn user_entry_handler_a(a: &Args, user: User, ex: &mut ExchangeA) -> ActionResultWrap {
    perform(a, user, ex)
}
#[inline(never)]
pub fn user_entry_handler_b(a: &Args, user: User, ex: &mut ExchangeB) -> ActionResultWrap {
    perform(a, user, ex)
}
#[inline(never)]
pub fn user_entry_handler_c(a: &Args, user: User, ex: &mut ExchangeC) -> ActionResultWrap {
    perform(a, user, ex)
}
#[inline(always)]
fn perform<const P: usize, S: State>(a: &Args, user: User, ex: &mut Exchange<P, S>) -> ActionResultWrap {
    if a.idx >= ex.items.len() as u64 { return Err(ActionError::BadIndex); }
    if a.idx != 0 { return Err(ActionError::NotFirst); }
    let flag = a.flag;
    if ex.map.contains(&user) { return Err(ActionError::Exists); }
    check(ex, user, 2)?;
    ex.map.insert(user, Entry { n: 0, flag, _s: PhantomData });
    Ok(Success::Unit)
}
fn main() {
    let mut ea: Box<ExchangeA> = unsafe { Box::new_zeroed().assume_init() };
    let mut eb: Box<ExchangeB> = unsafe { Box::new_zeroed().assume_init() };
    let mut ec: Box<ExchangeC> = unsafe { Box::new_zeroed().assume_init() };
    let fa: fn(&Args, User, &mut ExchangeA) -> ActionResultWrap = black_box(user_entry_handler_a);
    let fb: fn(&Args, User, &mut ExchangeB) -> ActionResultWrap = black_box(user_entry_handler_b);
    let fc: fn(&Args, User, &mut ExchangeC) -> ActionResultWrap = black_box(user_entry_handler_c);
    let _ = black_box(fa(&Args { idx: 0, flag: true }, User([0; 20]), &mut ea));
    let _ = black_box(fb(&Args { idx: 0, flag: true }, User([0; 20]), &mut eb));
    let _ = black_box(fc(&Args { idx: 0, flag: true }, User([0; 20]), &mut ec));
    let _ = black_box(check(&mut ea, User([1; 20]), black_box(3)));
    let _ = black_box(check(&mut eb, User([1; 20]), black_box(3)));
    let _ = black_box(check(&mut ec, User([1; 20]), black_box(3)));
    let _ = black_box(ea.map.insert(User([1; 20]), Entry { n: black_box(5), flag: false, _s: PhantomData }));
    let _ = black_box(ec.map.insert(User([1; 20]), Entry { n: black_box(5), flag: false, _s: PhantomData }));
}
