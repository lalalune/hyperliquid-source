#[derive(Debug)]
#[allow(dead_code)]
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    Amt(u64) = 0x154,
    NoCh = 0x156,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    X0(String, Vec<u64>) = 272,
    X1(String, Vec<u64>) = 273,
    X2(String, Vec<u64>) = 274,
    X3(String, Vec<u64>) = 275,
    X4(String, Vec<u64>) = 276,
    X5(String, Vec<u64>) = 277,
    X6(String, Vec<u64>) = 278,
    X7(String, Vec<u64>) = 279,
    X8(String, Vec<u64>) = 280,
    X9(String, Vec<u64>) = 281,
    Io(std::io::Error) = 0x130,
    Io2(String, std::io::Error) = 0x131,
    Vs(Vec<String>, String) = 0x132,
    Last = 0x1a1,
}
