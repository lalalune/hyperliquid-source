//! Lower #115 register FDE 0x2c36770: replay of the MIT register-generic reconstruction.
//! Only the state layout with clearinghouses at +0x7c0 is built and audited here.
//! Offsets and the request layout are read from the target disassembly; names are invented.
#![allow(dead_code)]
#![forbid(unsafe_code)]
#[cfg(not(test))]
use ext::resolve;
use ext::{Ch, L1Error, Sub};
#[derive(Clone, Copy)]
pub struct Arg20(pub [u8; 20]);
pub enum Extra { None, Some([u64; 10]) }
pub struct Inner { pub a: Option<usize>, pub b: Option<usize>, pub x: u64, pub r: u64 }
pub struct Req { pub flag: Option<Arg20>, pub arg: Arg20, pub inner: Inner, pub e: Extra }
#[repr(C)]
pub struct St { _p: [u64; 0x12], pub sub: Sub, _q: [u8; 0x7c0 - 0xb0], pub chs: Vec<Ch> }
pub trait Host { fn chs(&self) -> &Vec<Ch>; fn sub(&self) -> &Sub; }
impl Host for St { #[inline(always)] fn chs(&self) -> &Vec<Ch> { &self.chs } #[inline(always)] fn sub(&self) -> &Sub { &self.sub } }
#[cfg(not(test))]
#[inline(never)]
pub fn dexreg_submit<S: Host>(st: &mut S, ctx: &mut u64, req: Req, z: bool) -> Result<u64, L1Error> { std::hint::black_box((st as *mut S, ctx, &req, z)); Err(L1Error::Last) }
include!("clearinghouses.rs");

fn main() {
    let c: &mut u64 = std::hint::black_box(None::<&mut u64>).unwrap();
    let n: &String = std::hint::black_box(None::<&String>).unwrap();
    let a: Arg20 = std::hint::black_box(Arg20([7; 20]));
    let s1: &mut St = std::hint::black_box(None::<&mut St>).unwrap();
    let _ = std::hint::black_box(dexreg_register(s1, c, std::hint::black_box(5), a, n));
    let rq: Req = std::hint::black_box(None::<Req>).unwrap();
    let _ = std::hint::black_box(dexreg_submit(s1, c, rq, std::hint::black_box(true)));
}

// Test substitutes observe only the call ABI and branches pinned in the caller.
// They do not reconstruct either callee's business behavior.
#[cfg(test)]
fn resolve(_: &Sub, x: u64, name: &String) -> Result<u64, L1Error> {
    assert!(name.len() <= 100);
    if name == "resolve-error" { Err(L1Error::Small(17, 29)) } else { Ok(x ^ 0x55) }
}

#[cfg(test)]
fn dexreg_submit<S: Host>(st: &mut S, ctx: &mut u64, req: Req, z: bool) -> Result<u64, L1Error> {
    assert!(!z);
    assert_eq!(req.inner.a, Some(1));
    assert_eq!(req.inner.b, Some(1));
    assert_eq!(req.inner.x, st.chs()[1].f58);
    assert_eq!(req.inner.r, req.inner.x ^ 0x55);
    assert_eq!(req.arg.0, [0xA5; 20]);
    assert!(req.flag.is_none());
    assert!(matches!(req.e, Extra::None));
    *ctx += 1;
    Ok(req.inner.r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> St {
        St { _p: [0; 0x12], sub: Sub { a: [0; 4] }, _q: [0; 0x7c0 - 0xb0],
             chs: vec![Ch::fixture(0), Ch::fixture(0x1234)] }
    }

    #[test]
    fn name_byte_limit_and_request_layout() {
        let mut st = state();
        let mut calls = 0;
        for name in [String::new(), "a".repeat(99), "a".repeat(100), "é".repeat(50)] {
            assert_eq!(dexreg_register(&mut st, &mut calls, 1, Arg20([0xA5; 20]), &name).unwrap(), 0x1261);
        }
        assert_eq!(calls, 4);
        for name in ["a".repeat(101), "é".repeat(51)] {
            match dexreg_register(&mut st, &mut calls, 1, Arg20([0xA5; 20]), &name) {
                Err(L1Error::NameTooLong(ptr)) => assert_eq!(ptr, &name as *const String as usize),
                result => panic!("unexpected {result:?}"),
            }
        }
        assert_eq!(calls, 4);
        assert_eq!(std::mem::size_of::<Req>(), 0xB8);
        assert_eq!(std::mem::size_of::<Ch>(), 0x510);
        assert_eq!(std::mem::offset_of!(St, chs), 0x7C0);
        assert_eq!(std::mem::size_of::<L1Error>(), 0x70);
        assert_eq!(std::mem::align_of::<L1Error>(), 16);
    }

    #[test]
    fn resolver_error_prevents_submission_and_preserves_payload() {
        let mut calls = 0;
        assert!(matches!(dexreg_register(&mut state(), &mut calls, 1, Arg20([0xA5; 20]),
                        &String::from("resolve-error")), Err(L1Error::Small(17, 29))));
        assert_eq!(calls, 0);
    }

    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn index_equal_to_length_panics_before_long_name_guard() {
        dexreg_register(&mut state(), &mut 0, 2, Arg20([0; 20]), &"x".repeat(101)).unwrap();
    }

    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn maximum_index_panics() {
        dexreg_register(&mut state(), &mut 0, usize::MAX, Arg20([0; 20]), &String::new()).unwrap();
    }
}
