//! Address and the metadata layout. MIT.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);
/// Row of 0x158 bytes; only the deployer at +0x12c is read.
#[repr(C)]
pub struct Token {
    pub pre: [u8; 0x12c],
    pub deployer: Option<Address>,
    pub rest: [u8; 23],
}
#[repr(C)]
pub struct Meta {
    pub spots: Vec<[u64; 4]>,
    pub tokens: Vec<Token>,
}
