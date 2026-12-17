#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    DepositZero = 0x30,
    WithdrawZero = 0x31,
    Unknown = 0x156,
    TooLong = 0x158,
    InvalidStep = 0x19b,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    Other([u128; 6]) = 417,
}

#[repr(C)]
pub struct Dex {
    pub pad: [u8; 0x50],
    pub index: usize,
}
#[inline(never)]
pub fn dex<'a>(dexes: &'a [u8; 16], name: &str) -> Result<&'a Dex, ActionError> {
    std::hint::black_box((dexes, name));
    std::hint::black_box(Err(ActionError::Unknown))
}
