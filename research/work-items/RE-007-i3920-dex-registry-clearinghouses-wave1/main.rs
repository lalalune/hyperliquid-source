#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room Node #115 reconstruction of two previously uncompared first-party
//! `dex-registry` (`#3920`) `l1/src/dex_registry/clearinghouses.rs` FDEs:
//! - `0x557d9f0..0x557dbb7` (455 B): third CGU copy of generic `dexreg_register<St>`
//!   (clearinghouses Vec at `+0x7c0`, name length guard `<= 100`).
//! - `0x434fae0..0x434fc29` (329 B): `dexreg_is_active` query (name length guard
//!   `<= 100`, `resolve_dex_name`, `chs.get(entry.pdi)` + `opt_a`/`opt_b` predicate).

use ext::{Ch, L1Error, Sub};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Arg20(pub [u8; 20]);
pub enum Extra {
    None,
    Some([u64; 10]),
}
pub struct Inner {
    pub a: Option<usize>,
    pub b: Option<usize>,
    pub x: u64,
    pub r: u64,
}
pub struct Req {
    pub flag: Option<Arg20>,
    pub arg: Arg20,
    pub inner: Inner,
    pub e: Extra,
}

#[repr(C)]
pub struct St {
    pub _p: [u64; 0x12],
    pub sub: Sub,
    pub _q: [u8; 0x7c0 - 0xb0],
    pub chs: Vec<Ch>,
}

pub trait Host {
    fn chs(&self) -> &Vec<Ch>;
    fn sub(&self) -> &Sub;
}

impl Host for St {
    #[inline(always)]
    fn chs(&self) -> &Vec<Ch> {
        &self.chs
    }
    #[inline(always)]
    fn sub(&self) -> &Sub {
        &self.sub
    }
}

#[repr(u64)]
pub enum InfoResp {
    V0(u64),
    V1(u64),
    V2(u64),
    V3(u64),
    V4(u64),
    V5(u64),
    V6(bool),
}

#[inline(never)]
pub fn dexreg_submit<S: Host>(
    st: &mut S,
    ctx: &mut u64,
    req: Req,
    z: bool,
) -> Result<u64, L1Error> {
    black_box((st as *mut S, ctx, &req, z));
    Err(L1Error::Last)
}

#[inline(never)]
pub fn dexreg_register<S: Host>(
    st: &mut S,
    ctx: &mut u64,
    pdi: usize,
    arg: Arg20,
    name: &String,
) -> Result<u64, L1Error> {
    let ch = st.chs().get(pdi).ok_or(L1Error::UnknownPdi).unwrap();
    if name.len() <= 100 {
        let x = ch.f58;
        let r = ext::resolve(st.sub(), x, name)?;
        let req = Req {
            flag: None,
            arg,
            inner: Inner {
                a: Some(pdi),
                b: Some(pdi),
                x,
                r,
            },
            e: Extra::None,
        };
        dexreg_submit(st, ctx, req, false)
    } else {
        Err(L1Error::NameTooLong(name as *const String as usize))
    }
}

#[inline(never)]
pub fn dexreg_is_active(name: &String, chs: &Vec<Ch>) -> Result<InfoResp, L1Error> {
    if name.len().cmp(&100) == core::cmp::Ordering::Greater {
        return Err(L1Error::NameTooLong(name as *const String as usize));
    }
    let entry = ext::resolve_dex_name(chs, name.as_str())?;
    let ch = chs.get(entry.pdi).ok_or(L1Error::UnknownPdi).unwrap();
    let active = ch.opt_a.is_some() && !matches!(ch.opt_b, Some(ext::OptB::C));
    Ok(InfoResp::V6(active))
}

fn main() {
    let c: &mut u64 = black_box(None::<&mut u64>).unwrap();
    let n: &String = black_box(None::<&String>).unwrap();
    let a: Arg20 = black_box(Arg20([7; 20]));
    let s1: &mut St = black_box(None::<&mut St>).unwrap();
    let _ = black_box(dexreg_register(s1, c, black_box(5), a, n));
    let rq: Req = black_box(None::<Req>).unwrap();
    let _ = black_box(dexreg_submit(s1, c, rq, black_box(true)));
    black_box(dexreg_is_active as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ch(f58: u64, opt_a: Option<String>, opt_b: Option<ext::OptB>) -> Ch {
        Ch {
            _p0: [0; 0x58],
            f58,
            _p1: [0; 0x378 - 0x60],
            opt_a,
            _p2: [0; 0x408 - 0x390],
            opt_b,
            _p3: [0; 0x510 - 0x420],
        }
    }

    #[test]
    fn dexreg_is_active_name_length_boundary() {
        let chs = vec![mk_ch(1, Some("a".into()), None)];
        let ok_100 = "x".repeat(100);
        let err_101 = "x".repeat(101);
        // 100 bytes passes length check and reaches resolve_dex_name (returns Last in stub)
        assert!(matches!(dexreg_is_active(&ok_100, &chs), Err(L1Error::Last)));
        // 101 bytes fails length check immediately with NameTooLong
        assert!(matches!(
            dexreg_is_active(&err_101, &chs),
            Err(L1Error::NameTooLong(p)) if p == (&err_101 as *const String as usize)
        ));
    }

    #[test]
    fn dexreg_register_name_length_and_pdi_boundaries() {
        let mut st = St {
            _p: [0; 0x12],
            sub: Sub { a: [0; 4] },
            _q: [0; 0x7c0 - 0xb0],
            chs: vec![mk_ch(42, None, None)],
        };
        let mut ctx = 0u64;
        let ok_100 = "y".repeat(100);
        let err_101 = "y".repeat(101);
        assert!(matches!(
            dexreg_register(&mut st, &mut ctx, 0, Arg20([1; 20]), &ok_100),
            Err(L1Error::Last)
        ));
        assert!(matches!(
            dexreg_register(&mut st, &mut ctx, 0, Arg20([1; 20]), &err_101),
            Err(L1Error::NameTooLong(p)) if p == (&err_101 as *const String as usize)
        ));
    }

    #[test]
    fn ch_size_and_predicate_matrix() {
        assert_eq!(core::mem::size_of::<Ch>(), 0x510);
        let cases = [
            (None, None, false),
            (None, Some(ext::OptB::C), false),
            (Some("k".into()), None, true),
            (Some("k".into()), Some(ext::OptB::A("v".into())), true),
            (Some("k".into()), Some(ext::OptB::B), true),
            (Some("k".into()), Some(ext::OptB::C), false),
        ];
        for (a, b, want) in cases {
            let ch = mk_ch(0, a, b);
            let got = ch.opt_a.is_some() && !matches!(ch.opt_b, Some(ext::OptB::C));
            assert_eq!(got, want);
        }
    }
}
