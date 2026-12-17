//! Candidate source for node #115 0x38bebf0 (651 B), PARTIAL: builds to 653 B with one differing
//! instruction (the error-path result tag store is not merged into the shared join).
//! Perp position read: dex = n / 10000, asset = n % 10000, clearinghouse rows of 0x510 bytes,
//! user state lookup with a LazyLock default, then the opaque position computation.
use std::sync::LazyLock;
use up::*;

pub mod errs {
    use up::E;
    pub struct Msg(pub String);
    impl From<E> for Msg {
        fn from(e: E) -> Msg { Msg(describe(&e, false)) }
    }
    #[inline(never)]
    pub fn describe(e: &E, verbose: bool) -> String { format!("{e:?}{verbose}") }
}
use errs::describe;

static DEFAULT: LazyLock<UserState> = LazyLock::new(UserState::default);

#[derive(Clone, Copy)]
pub struct Out { pub a: u64, pub b: u64, pub c: u64, pub d: u32, pub flag: bool }

fn get_ch(chs: &[Ch], dex: usize) -> Result<&Ch, E> { chs.get(dex).ok_or(E::MissingIndex) }

fn has_asset(chs: &[Ch], n: u64) -> bool {
    match get_ch(chs, (n / 10000) as usize) {
        Ok(c) => ((n % 10000) as usize) < c.assets.len(),
        Err(_) => false,
    }
}

#[inline(never)]
fn position(chs: &[Ch], user: Addr, n: u64) -> Result<Out, errs::Msg> {
    let user = user;
    if !has_asset(chs, n) {
        Err(E::UnknownPerpAsset(n))?;
    }
    let ch = get_ch(chs, (n / 10000) as usize).unwrap();
    let st = up::users_get(&ch.users, &user).unwrap_or(&*DEFAULT);
    let r = big(st, n, ch);
    let (flag, d, c) = match r.kind {
        Kind::A(d) => (false, d, 0),
        Kind::B(d, c) => (true, d, c),
    };
    Ok(Out { a: r.a, b: r.b, c, d, flag })
}

#[inline(never)]
pub fn caller(chs: &[Ch], user: &Addr, x: u32) -> u64 {
    match position(chs, *user, x as u64) {
        Ok(o) => o.a ^ o.b ^ o.c ^ o.d as u64 ^ o.flag as u64,
        Err(s) => s.0.len() as u64,
    }
}

fn main() {
    let chs: Vec<Ch> = Vec::new();
    let a: Addr = [std::env::args().count() as u8; 20];
    println!("{}", describe(&E::V5, std::env::args().count() > 3));
    println!("{}", caller(std::hint::black_box(&chs), &a, std::hint::black_box(7)));
}
