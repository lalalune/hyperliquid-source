//! Types of another crate.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

/// One token row, 0x158 bytes. Only the deployer is read here.
#[repr(C)]
pub struct Token {
    head: [u8; 0x142],
    pub deployer: Option<Address>,
    tail: [u64; 0],
}

impl Token {
    pub fn new(deployer: Option<Address>) -> Self {
        Self { head: [0; 0x142], deployer, tail: [] }
    }
}

#[repr(C)]
pub struct SpotMeta {
    head: [u64; 3],
    pub tokens: Vec<Token>,
}

const _: () = assert!(size_of::<Token>() == 0x158 && std::mem::offset_of!(SpotMeta, tokens) == 0x18);

impl SpotMeta {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self { head: [0; 3], tokens }
    }

    #[inline]
    pub fn token(&self, token: u64) -> &Token {
        self.tokens.get(token as usize).unwrap()
    }
}
