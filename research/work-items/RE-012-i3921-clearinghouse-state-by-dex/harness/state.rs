// SPDX-License-Identifier: MIT
//! Static model of the node 115 clearinghouseState reader at 0x297bb50. Never linked or run.
//! Layouts are stand-ins sized from the target; only the reader body is compared.
#[repr(C)]
pub struct State {
    prefix: [u8; 0x1330],
    dexes: Vec<Dex>,
    rest: [u8; 0x100],
}
#[repr(C)]
pub struct Dex {
    pre: [u8; 80],
    id: usize,
    tail: [u8; 1296 - 88],
}
type Address = [u8; 20];
// Partial discriminant range with an opaque payload; 0x158 is the name-length error.
#[repr(u16)]
pub enum Error {
    Payload([u128; 6]) = 0,
    UnknownDex = 342,
    TooLong([std::mem::MaybeUninit<u8>; 22], usize) = 344,
    Last = 417,
}
// 112-byte reply written by 0x2b91f90 (fields beyond the size are stand-ins).
#[repr(C)]
pub struct Reply {
    positions: Vec<[u64; 8]>,
    values: [f64; 11],
}
pub enum Scope<'a> {
    State(&'a State),
    Other(u32),
}
// External edges: the DEX lookup (GOT slot 0x64e6a68) and the reply's inputs.
extern "Rust" {
    fn lookup<'a>(dexes: &'a Vec<Dex>, name: &str) -> Result<&'a Dex, Error>;
    fn positions(k: &Address, d: &Dex) -> Vec<[u64; 8]>;
    fn value(k: &Address, d: &Dex, s: &Scope, f: bool, i: usize) -> f64;
}
// Stand-in for the reply builder 0x2b91f90. Only its call ABI is modelled.
#[inline(never)]
fn reply(k: &Address, d: &Dex, s: &Scope, f: bool) -> Reply {
    Reply {
        positions: unsafe { positions(k, d) },
        values: core::array::from_fn(|i| unsafe { value(k, d, s, f, i) }),
    }
}
#[repr(C)]
pub struct Query {
    dex: String,
    user: Address,
}
mod names {
    use super::*;
    pub(super) fn valid(dex: String) -> Result<String, Error> {
        if dex.len() > 100 {
            Err(Error::TooLong(
                [std::mem::MaybeUninit::uninit(); 22],
                dex.len(),
            ))
        } else {
            Ok(dex)
        }
    }
}
use names::valid;
// The compared reader. by_dex is inlined only after its own return slot was forwarded.
#[inline(never)]
fn clearinghouse_state(q: Query, s: &State) -> Result<Reply, Error> {
    let dex = valid(q.dex)?;
    let user = q.user;
    by_dex(s, &dex, &user)
}
fn by_dex(s: &State, dex: &str, user: &Address) -> Result<Reply, Error> {
    let d = unsafe { lookup(&s.dexes, dex) }?;
    Ok(reply(user, d, &Scope::State(s), false))
}
#[no_mangle]
pub fn call(q: Query, s: &State) -> Result<Reply, Error> {
    clearinghouse_state(q, s)
}
// A second user of the reply builder keeps it outlined.
#[no_mangle]
pub fn call2(k: &Address, d: &Dex, s: &State) -> Reply {
    reply(k, d, &Scope::State(s), true)
}
const _: () = assert!(size_of::<Result<Reply, Error>>() == 128);
