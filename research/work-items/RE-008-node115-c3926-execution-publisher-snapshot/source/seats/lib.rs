//! Records with an address and a byte. In #115 this lives in another crate: publish reaches that crate's own copy of
//! RawVecInner::try_allocate_in at 0x43bd780.
use std::net::Ipv4Addr;
pub mod bulk;
pub mod list;
/// Row of 80 bytes with a packed address at 0x45.
#[repr(C)]
pub struct Row { words: [u64; 8], pad: [u8; 5], place: (Ipv4Addr, u8), tail: [u8; 6] }
#[repr(C)]
pub struct Placed { rows: Option<Vec<Row>>, word: u64 }
pub struct Places { rows: Vec<(Ipv4Addr, u8)>, word: u64 }
impl Places { pub fn empty() -> Self { Self { rows: Vec::new(), word: 1 } } }
impl Placed {
    pub fn places(&self) -> Places { Places { rows: list::addresses(&self.rows), word: self.word } }
}
crate::bulk::steps! { s0 s1 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 s12 s13 s14 s15 s16 s17 s18 s19 s20 s21 s22 s23 s24 s25 s26 s27 s28 s29 s30 s31 s32 s33 s34 s35 s36 s37 s38 s39 }
