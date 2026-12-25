#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    BadDecimal = 0xac,
    BadAmount = 0xad,
    BadText = 0xb0,
    BadSubaccount = 0xbb,
    BadUsdAmount = 0x146,
    Last = 0x1a1,
}
