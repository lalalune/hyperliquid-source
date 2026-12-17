//! Source for node #115 0x38bebf0, 651 B. The post-ThinLTO object body is relocation-qualified equal to
//! the target, see qualify.py. The linked body has the same 147 instructions, see verify.py.
//! Perp position read: dex = n / 10000, asset = n % 10000, clearinghouse rows of 0x510 bytes,
//! user state lookup with a LazyLock default, then the opaque position computation.
use std::sync::LazyLock;
use up::*;

use errors as errs;
use assets::has_asset;

static DEFAULT: LazyLock<UserState> = LazyLock::new(UserState::default);

#[derive(Clone, Copy)]
pub struct Out { pub a: u64, pub b: u64, pub c: u64, pub d: u32, pub flag: bool }

#[inline(never)]
fn position(chs: &[Ch], user: Addr, n: u64) -> Result<Out, errs::Msg> {
    let user = user;
    if !has_asset(chs, n) {
        let r: Result<(), E> = Err(E::UnknownPerpAsset(n));
        let m: errs::Msg = r.unwrap_err().into();
        return Err(m);
    }
    let ch = chlist::ch(chs, n);
    let st = up::users_get(&ch.users, &user).unwrap_or(&*DEFAULT);
    let out = {
        let r = big(st, n, ch);
        let (flag, d, c) = match r.kind {
            Kind::A(d) => (false, d, 0),
            Kind::B(d, c) => (true, d, c),
        };
        Out { a: r.a, b: r.b, c, d, flag }
    };
    Ok(out)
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
    println!("{}", errs::describe_with(&E::V5, std::env::args().count() > 3));
    println!("{}", caller(std::hint::black_box(&chs), &a, std::hint::black_box(7)));
}
