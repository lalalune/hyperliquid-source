#[repr(C)]
pub struct State {
    prefix: [u8; 0x1330],
    dexes: Vec<Dex>,
    mid: [u8; 0x47c8 - 0x1348],
    users: Users,
}
#[repr(C)]
pub struct Users([u64; 6]);
#[repr(C)]
pub struct Dex {
    pre: [u8; 80],
    id: usize,
    tail: [u8; 1296 - 88],
}
type Address = [u8; 20];
#[repr(u16)]
pub enum Error {
    Payload([u128; 6]) = 0,
    UnknownDex = 342,
    TooLong = 344,
    Last = 417,
}
#[repr(C)]
pub struct Item {
    name: String,
    user: Address,
    master: Address,
}
pub struct Out {
    name: String,
    sub_account_user: Address,
    master: Address,
    clearinghouse_state: Reply,
    spot: Spot,
}
const _: () = assert!(core::mem::offset_of!(Out, spot) == 0 && core::mem::offset_of!(Out, name) == 0xa8
    && core::mem::offset_of!(Out, clearinghouse_state) == 0xc0 && core::mem::offset_of!(Out, sub_account_user) == 0x130
    && core::mem::offset_of!(Out, master) == 0x144);
#[repr(C)]
pub struct Spot {
    balances: Vec<[u64; 8]>,
    kind: Kind,
    rest: [u64; 17],
}
#[repr(u64)]
pub enum Kind { Only = 0 }

#[repr(C)]
pub struct Reply {
    positions: Vec<Position>,
    values: [f64; 11],
}
#[repr(C)]
pub struct Position {
    pre: [u64; 4],
    coin: String,
    rest: [u64; 11],
}
pub enum Scope<'a> {
    State(&'a State),
    Other(u32),
}
const _: () = assert!(size_of::<Out>() == 0x158);
extern "Rust" {
    fn lookup<'a>(dexes: &'a Vec<Dex>, name: &str) -> Result<&'a Dex, Error>;
    fn find<'a>(m: &'a Users, k: &Address) -> Option<&'a Vec<Item>>;
    fn positions(k: &Address, d: &Dex) -> Vec<Position>;
    fn value(k: &Address, d: &Dex, s: &Scope, f: bool, i: usize) -> f64;
    fn balances(k: &Address, s: &State, f: bool) -> Vec<[u64; 8]>;
    fn word(k: &Address, s: &State, i: usize) -> u64;
}
#[inline(never)]
fn reply(k: Address, d: &Dex, s: &Scope, f: bool) -> Reply {
    Reply {
        positions: unsafe { positions(&k, d) },
        values: core::array::from_fn(|i| unsafe { value(&k, d, s, f, i) }),
    }
}
#[inline(never)]
fn spot_state(k: Address, s: &State, f: bool) -> Spot {
    Spot {
        balances: unsafe { balances(&k, s, f) },
        kind: Kind::Only,
        rest: core::array::from_fn(|i| unsafe { word(&k, s, i) }),
    }
}
#[inline(never)]
fn sub_account(i: &Item, d: &Dex, s: &State) -> Out {
    let user = i.user;
    let name = i.name.clone();
    let clearinghouse_state = reply(user, d, &Scope::State(s), false);
    Out {
        name,
        sub_account_user: user,
        master: i.master,
        clearinghouse_state,
        spot: spot_state(user, s, true),
    }
}
#[inline(never)]
fn get<'a>(m: &'a Users, k: &Address) -> Option<&'a Vec<Item>> {
    unsafe { find(m, k) }
}
#[repr(C)]
pub struct Query {
    dex: String,
    user: Address,
}
pub trait Copyless { fn user(&self) -> &Address; }
impl Copyless for Query { fn user(&self) -> &Address { &self.user } }
pub trait Named { fn name(&self) -> Result<&String, Error>; }
impl Named for Query {
    fn name(&self) -> Result<&String, Error> {
        let dex = &self.dex;
    if dex.len() > 100 {
        Err(Error::TooLong)
    } else {
        Ok(dex)
    }
    }
}
#[inline(never)]
fn rows<Q: Named + Copyless>(q: Q, s: &State) -> Result<Option<Vec<Out>>, Error> {
    let q = q;
    let d = unsafe { lookup(&s.dexes, q.name()?) }?;
    let rows = get(&s.users, &{ *q.user() });
    Ok(rows.map(|e| build(e, d, s)))
}
#[inline(always)]
fn build(e: &Vec<Item>, d: &Dex, s: &State) -> Vec<Out> {
    e.iter().map(move |i| sub_account(i, d, s)).collect()
}
#[no_mangle]
pub fn call3(e: &Vec<Item>, d: &Dex, s: &State) -> Vec<Out> {
    build(e, d, s)
}
#[no_mangle]
pub fn call(q: Query, s: &State) -> Result<Option<Vec<Out>>, Error> {
    rows(q, s)
}
#[no_mangle]
pub fn call2<'a>(s: &'a State, k: &Address) -> Option<&'a Vec<Item>> {
    get(&s.users, k)
}
#[no_mangle]
pub fn call4(k: Address, d: &Dex, s: &State) -> Reply {
    reply(k, d, &Scope::State(s), true)
}
#[no_mangle]
pub fn call5(k: Address, s: &State) -> Spot {
    spot_state(k, s, false)
}
