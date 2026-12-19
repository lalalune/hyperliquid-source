#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Stand-in l1 crate: layouts and signatures of the dex_registry Slot API (MIT).

#[derive(Debug)]
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    UnknownPdi = 0x156,
    S1(String) = 2,
    PdiMismatch = 0x194,
    Last = 0x1a1,
}

pub struct Ch {
    pub pad: [u8; 0x510],
}
pub struct Pd {
    pub pad: [u8; 0x200],
}
pub struct NewCh {
    pub pd: Pd,
    pub ch: Ch,
}
pub struct Pds {
    pub v: Vec<Pd>,
}
pub struct Chs {
    pub v: Vec<Ch>,
}
pub struct Reg<'a> {
    pub pds: &'a mut Pds,
    pub chs: &'a mut Chs,
}
pub enum SlotInner {
    New(Box<NewCh>),
    Existing(usize),
}
pub struct Slot<'a> {
    pub reg: &'a mut Reg<'a>,
    pub inner: SlotInner,
}

/// Copied by value and passed by reference: 12 bytes, 4-byte aligned.
#[cfg(not(ctx_u64))]
#[derive(Clone, Copy)]
pub struct Ctx {
    pub a: [u32; 2],
    pub b: u32,
}

/// Control: the same fields as one u64 and one u32 (16 bytes) move the copy up the frame.
#[cfg(ctx_u64)]
#[derive(Clone, Copy)]
pub struct Ctx {
    pub a: u64,
    pub b: u32,
}

pub struct RegArg {
    pub s1: String,
    pub s2: String,
    pub tail: u64,
}

/// The bool field carries the niche, so rustc places it at offset 0 although it is declared second.
#[cfg(not(meta_u8))]
pub struct Meta {
    pub b: u8,
    pub a: bool,
}

/// Control: two plain bytes keep declaration order and swap the two stores.
#[cfg(meta_u8)]
pub struct Meta {
    pub b: u8,
    pub a: u8,
}

impl<'a> Slot<'a> {
    pub fn existing(reg: &'a mut Reg<'a>, pdi: usize) -> Self {
        Slot { reg, inner: SlotInner::Existing(pdi) }
    }

    #[inline(never)]
    pub fn register_asset(self, ctx: &Ctx, arg: RegArg, flag: bool, meta: &Meta) -> Result<Slot<'a>, L1Error> {
        if std::hint::black_box((ctx.b as u64, arg.tail, flag, meta.b)).0 == 3 {
            return Err(L1Error::Small(1, 2));
        }
        Ok(self)
    }

    #[inline(never)]
    pub fn commit(self) -> Result<usize, L1Error> {
        match self.inner {
            SlotInner::Existing(pdi) => Ok(pdi),
            SlotInner::New(b) => {
                let NewCh { pd, ch } = *b;
                if self.reg.chs.v.len() == 7 {
                    return Err(L1Error::PdiMismatch);
                }
                let pdi = self.reg.chs.v.len();
                self.reg.chs.v.push(ch);
                self.reg.pds.v.push(pd);
                Ok(pdi)
            }
        }
    }
}
