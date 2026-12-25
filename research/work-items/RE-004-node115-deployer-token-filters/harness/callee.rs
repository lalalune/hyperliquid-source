//! Types and small functions of another crate. The bodies are stand-ins.
use std::hint::black_box;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub fn zero() -> Self {
        Self([0; 20])
    }
}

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

/// A set of addresses. The node asks an out-of-line function of another crate.
#[derive(Default)]
pub struct Listed(pub Vec<Address>);

impl Listed {
    #[inline(never)]
    pub fn contains(&self, address: &Address) -> bool {
        let (set, address) = black_box((self, address));
        set.0.contains(address)
    }

    #[inline]
    fn has(&self, user: Address) -> bool {
        self.contains(&user)
    }
}

/// The fields of the state that the two filters read, at the offsets of the node.
#[repr(C)]
pub struct State {
    head: [u64; 0xa8 / 8],
    pub tokens: Vec<Token>,
    middle: [u64; (0x3f08 - 0xc0) / 8],
    pub first: Listed,
    rest: [u64; (0x4a78 - 0x3f20) / 8],
    pub second: Listed,
}

const _: () = {
    assert!(size_of::<Token>() == 0x158 && std::mem::offset_of!(State, tokens) == 0xa8);
    assert!(std::mem::offset_of!(State, first) == 0x3f08 && std::mem::offset_of!(State, second) == 0x4a78);
};

impl State {
    pub fn new(tokens: Vec<Token>, first: Listed, second: Listed) -> Box<Self> {
        Box::new(Self { head: [0; 21], tokens, middle: [0; 1993], first, rest: [0; 363], second })
    }

    #[inline]
    pub fn token(&self, token: u64) -> &Token {
        self.tokens.get(token as usize).unwrap()
    }

    /// The deployer to look for: none for the zero address and for a user of the first set.
    #[inline]
    pub fn first_deployer(&self, user: Address) -> Option<Address> {
        if self.first.has(user) || user == Address::zero() { None } else { Some(user) }
    }

    /// The same as `first_deployer`, with a reference to the user in the set lookup.
    #[inline]
    pub fn deployer_of(&self, user: Address) -> Option<Address> {
        if self.first.contains(&user) || user == Address::zero() { None } else { Some(user) }
    }

    /// The same with the second set.
    #[inline]
    pub fn second_deployer(&self, user: Address) -> Option<Address> {
        if self.second.has(user) || user == Address::zero() { None } else { Some(user) }
    }
}
