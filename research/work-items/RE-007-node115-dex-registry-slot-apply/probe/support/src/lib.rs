//! Stand-ins for the callees and types of RE-007-node115-dex-registry-slot-apply (MIT). Only signatures, layouts,
//! whether a callee keeps its by-value argument read-only, and whether drops can unwind matter to the caller bytes.
#![forbid(unsafe_code)]
#[derive(Debug)]
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    UnknownPdi = 0x156,
    NameTooLong(usize) = 0x158,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    V2(Vec<u64>, String) = 0x50,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    Last = 0x1a1,
}
pub struct Arg { pub name: String, pub items: Vec<[u64; 2]> }
#[derive(Clone, Copy)]
pub struct X(pub [u64; 8]);
#[inline(never)]
pub fn prepare(a: Arg, v: u64) -> Result<X, L1Error> {
    // Moves the argument out (read-only use of the parameter), so the caller passes its own pointer without a copy.
    // cfg neg_consuming_prepare: the callee drops it in place, which keeps a caller-side copy.
    #[cfg(not(neg_consuming_prepare))]
    let (a, v) = std::hint::black_box((a, v));
    #[cfg(neg_consuming_prepare)]
    let v = std::hint::black_box(v);
    #[cfg(neg_consuming_prepare)]
    let a = { let n = std::hint::black_box(&a).items.len(); drop(a); Arg { name: String::new(), items: vec![[0; 2]; n] } };
    if v == 3 { return Err(L1Error::Small(1, 2)); }
    if v == 7 { panic!() }
    Ok(X([a.items.len() as u64; 8]))
}
#[inline(never)]
pub fn apply(c: &mut Ch, x: X) -> Result<(), L1Error> {
    if std::hint::black_box((c as *mut Ch, x.0[0])).1 == 3 { return Err(L1Error::Small(1, 2)); }
    if x.0[1] == 7 { panic!() }
    Ok(())
}
pub type Dynb = Box<dyn std::any::Any>;
#[repr(C)]
pub struct Ch { pub a: Vec<String>, pub b: Dynb, pub c: Vec<Vec<u64>>, pub d: String, pub f58: u64, _p0: [u8; 0x378 - 0x60], pub f378: i64, _p1: [u8; 0x448 - 0x380], pub f448: u64, _p2: [u8; 0x469 - 0x450], pub f469: bool, _p3: [u8; 0x510 - 0x46a] }
#[repr(C)]
pub struct Pd { pub a: Vec<String>, pub b: Dynb, pub c: Vec<Vec<u64>>, pub d: String, _p: [u8; 0x200 - 0x58] }
#[repr(C)]
pub struct NewCh { pub pd: Pd, pub ch: Ch }
pub struct Pds { pub v: Vec<Pd> }
pub struct Chs { pub v: Vec<Ch> }
pub struct Reg<'a> { pub pds: &'a Pds, pub chs: &'a mut Chs }
