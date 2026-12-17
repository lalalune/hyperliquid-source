//! Clean-room rebuild of node #115 FDEs 0x2c36770 and 0x557d820 (455 B each): one generic l1/dex_registry
//! routine monomorphized over two state types whose clearinghouse Vec sits at +0x7c0 and +0x1330 (issue 3920).
//! Offsets and the request layout are read from the target disassembly; names are invented.
#![allow(dead_code)]
use ext::{Ch, L1Error, Sub};
#[derive(Clone, Copy)]
pub struct Arg20(pub [u8; 20]);
pub enum Extra { None, Some([u64; 10]) }
pub struct Inner { pub a: Option<usize>, pub b: Option<usize>, pub x: u64, pub r: u64 }
pub struct Req { pub flag: Option<Arg20>, pub arg: Arg20, pub inner: Inner, pub e: Extra }
#[repr(C)]
pub struct St { _p: [u64; 0x12], pub sub: Sub, _q: [u8; 0x7c0 - 0xb0], pub chs: Vec<Ch> }
#[repr(C)]
pub struct St2 { _p: [u64; 0x12], pub sub: Sub, _q: [u8; 0x1330 - 0xb0], pub chs: Vec<Ch> }
pub trait Host { fn chs(&self) -> &Vec<Ch>; fn sub(&self) -> &Sub; }
impl Host for St { #[inline(always)] fn chs(&self) -> &Vec<Ch> { &self.chs } #[inline(always)] fn sub(&self) -> &Sub { &self.sub } }
impl Host for St2 { #[inline(always)] fn chs(&self) -> &Vec<Ch> { &self.chs } #[inline(always)] fn sub(&self) -> &Sub { &self.sub } }
#[inline(never)]
pub fn dexreg_submit<S: Host>(st: &mut S, ctx: &mut u64, req: Req, z: bool) -> Result<u64, L1Error> { std::hint::black_box((st as *mut S, ctx, &req, z)); Err(L1Error::Last) }
#[inline(never)]
pub fn dexreg_register<S: Host>(st: &mut S, ctx: &mut u64, pdi: usize, arg: Arg20, name: &String) -> Result<u64, L1Error> {
    let ch = st.chs().get(pdi).ok_or(L1Error::UnknownPdi).unwrap();
    if name.len() <= 100 {
        let x = ch.f58;
        let r = ext::resolve(st.sub(), x, name)?;
        let req = Req { flag: None, arg, inner: Inner { a: Some(pdi), b: Some(pdi), x, r }, e: Extra::None };
        dexreg_submit(st, ctx, req, false)
    } else {
        Err(L1Error::NameTooLong(name as *const String as usize))
    }
}
fn main() {
    let c: &mut u64 = std::hint::black_box(None::<&mut u64>).unwrap();
    let n: &String = std::hint::black_box(None::<&String>).unwrap();
    let a: Arg20 = std::hint::black_box(Arg20([7; 20]));
    let s1: &mut St = std::hint::black_box(None::<&mut St>).unwrap();
    let _ = std::hint::black_box(dexreg_register(s1, c, std::hint::black_box(5), a, n));
    let s2: &mut St2 = std::hint::black_box(None::<&mut St2>).unwrap();
    let _ = std::hint::black_box(dexreg_register(s2, c, std::hint::black_box(5), a, n));
    let rq: Req = std::hint::black_box(None::<Req>).unwrap();
    let _ = std::hint::black_box(dexreg_submit(s1, c, rq, std::hint::black_box(true)));
    let rq2: Req = std::hint::black_box(None::<Req>).unwrap();
    let _ = std::hint::black_box(dexreg_submit(s2, c, rq2, std::hint::black_box(true)));
}
