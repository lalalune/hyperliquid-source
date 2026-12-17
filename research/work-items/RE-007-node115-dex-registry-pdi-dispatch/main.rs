#![forbid(unsafe_code)]
#![allow(dead_code)]

/// Minimal 0x70-byte, 16-byte-aligned L1 error envelope carrying the node #115
/// `UnknownPdi` discriminant (`0x156`) and an unwinding `Drop` glue call.
#[repr(u16)]
#[derive(Debug)]
enum L1Err {
    Pad([u128; 6]) = 0,
    UnknownPdi = 0x156,
    Ok = 0x1a2,
}

#[inline(never)]
fn opaque_may_unwind(p: &mut L1Err) {
    let tag = match p {
        L1Err::Pad(a) => a[0],
        L1Err::UnknownPdi => 1,
        L1Err::Ok => 2,
    };
    if core::hint::black_box(tag) == 99 {
        *p = L1Err::Pad([0; 6]);
        panic!("drop");
    }
}

impl Drop for L1Err {
    #[inline(never)]
    fn drop(&mut self) {
        opaque_may_unwind(self);
    }
}

#[repr(C)]
pub struct BookEntry {
    _pad0: [u8; 0xa8],
    pub inner: [u8; 0x120 - 0xa8],
}
#[repr(C)]
pub struct Clearinghouse {
    _p0: [u8; 0x58],
    pub field_58: u64,
    _p1: [u8; 0x510 - 0x60],
}

#[repr(C)]
pub struct Exchange {
    _pad: [u8; 0x1330],
    pub chs: Vec<Clearinghouse>,
}

impl Exchange {
    #[inline(never)]
    pub fn inner_2a88650(&mut self, arg: &u64, xo: E, pdi: usize) -> u64 {
        std::hint::black_box((self as *mut Self, arg, xo, pdi));
        std::hint::black_box(0)
    }

    #[inline(never)]
    pub fn dexreg_pdi_dispatch(&mut self, arg: &u64, pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let x = self.chs.get(pdi).ok_or(L1Err::UnknownPdi).unwrap().field_58;
        self.inner_2a88650(arg, if x != 0 { E(x, 0) } else { E(0, 1) }, pdi)
    }
}

/// Two 64-bit words passed in rdx/rcx: (clearinghouse field +0x58, 1 when that field is zero).
/// The source-level type is unknown; only the register-pair ABI is pinned.
pub struct E(u64, u64);

fn main() {
    let e: &mut Exchange = std::hint::black_box(None::<&mut Exchange>).unwrap();
    let a: &u64 = std::hint::black_box(&0); let p: usize = std::hint::black_box(3); std::hint::black_box(e.dexreg_pdi_dispatch(a, p));
}
