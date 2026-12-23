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
#[repr(C)]
pub struct Out {
    spot: Spot,
    name: String,
    clearinghouse_state: Reply,
    sub_account_user: Address,
    master: Address,
}
#[repr(C)]
pub struct Spot {
    balances: Vec<[u64; 8]>,
    rest: [u64; 18],
}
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
        rest: core::array::from_fn(|i| unsafe { word(&k, s, i) }),
    }
}
#[inline(never)]
fn sub_account(i: &Item, d: &Dex, s: &State) -> Out {
    let name = i.name.clone();
    let clearinghouse_state = reply(i.user, d, &Scope::State(s), false);
    Out {
        spot: spot_state(i.user, s, true),
        name,
        sub_account_user: i.user,
        master: i.master,
        clearinghouse_state,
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
    extra: u32,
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
    let name = q.name()?;
    let d = unsafe { lookup(&s.dexes, name) }?;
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
