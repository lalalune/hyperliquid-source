//! Layout model of the API error with its one-byte tag (37 variants) and of the error enums nested in it.
//! The variants are those of RE-005-node115-error-drop-glue of this repository; names carry no meaning.
type Other = Box<dyn std::error::Error + Send + Sync>;
pub enum Api {
    I0([u64; 9]),
    I1([u8; 3]),
    I2,
    I3(u64, Short),
    I4,
    I5,
    I6,
    I7,
    I8,
    I9,
    I10,
    I11,
    I12,
    I13,
    I14,
    I15(u64, Nested),
    I16,
    I17,
    I18,
    I19,
    I20,
    I21(String),
    I22,
    I23,
    I24,
    I25,
    I26,
    I27(String),
    I28,
    I29(String),
    I30(String),
    I31(u64, String),
    I32,
    I33,
    I34(Pair, u64, u64),
    I35,
    I36(Other),
}
pub enum Short {
    A0,
    A1,
    A2,
    A3,
    A4,
    A5,
    A6,
    A7,
    A8,
    A9,
    A10,
    A11(Nested),
    A12,
    A13(Other),
}
/// 38 variants with an eight-byte tag. Variant 22 owns optional bytes: their release gets the address of a field.
#[rustfmt::skip]
pub enum Nested {
    T0([u64; 4]), T1(u64), T2(u64), T3(u64), T4(u64), T5(u64), T6(u64), T7(u64), T8(u64), T9(u64), T10(u64), T11(u64), T12(u64),
    T13(u64), T14(u64), T15(u64), T16(u64), T17(u64), T18(u64), T19(u64), T20(u64), T21(u64), T22(Option<bytes::Bytes>), T23(Text),
    T24(u64), T25(u64), T26(u64), T27(u64), T28(u64), T29(u64), T30(u64), T31(u64), T32(u64), T33(u64), T34(u64), T35(u64), T36(u64),
    T37(Other),
}
pub enum Code {
    X0([u64; 2]),
    X1(Box<str>),
}
pub struct Pair {
    pub text: Option<String>,
    pub code: Option<Code>,
}
pub enum Text {
    U0,
    U1,
    A(String),
    U3,
}
/// 96 bytes, aligned to 16, with the error first.
#[repr(align(16))]
pub struct EstimateError(pub Api, pub u64);
