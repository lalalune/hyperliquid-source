// Clean-room error discriminant & layout model for RE-007 #3920 (0x2703230).
use std::hint::black_box as bb;

pub struct ErrDrop(pub String);
impl Drop for ErrDrop {
    #[inline(never)]
    fn drop(&mut self) {
        bb(&mut self.0);
        if bb(false) {
            panic!("ed");
        }
    }
}

#[repr(u16)]
pub enum Error {
    E0(ErrDrop) = 0,
    E1([u128; 6]) = 1,
    E2(u8, [u8; 5]) = 2,
    E3 = 3,
    E10(String) = 10,
    E11(String, String) = 11,
    E12(u64, String) = 12,
    E13(String, u64) = 13,
    E14(String, u32, String) = 14,
    E15(String, String, String) = 15,
    E16(u64, u64, String) = 16,
    E17(String, u8) = 17,
    E18(u8, String) = 18,
    E19(String, u16) = 19,
    E20(u16, String) = 20,
    E21(String, u32) = 21,
    E22(u32, String) = 22,
    E23(String, bool) = 23,
    E24(bool, String) = 24,
    E25(Vec<u64>) = 25,
    E26(Vec<String>) = 26,
    E27(Box<String>) = 27,
    E342 = 0x156,
    E417 = 417,
}

impl std::fmt::Debug for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        bb((self, f));
        Ok(())
    }
}
