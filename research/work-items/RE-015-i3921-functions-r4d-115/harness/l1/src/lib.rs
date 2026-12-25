//! Chain data behind the reads, outside the reading crate. Layouts are read from #115; names are descriptive.
#![forbid(unsafe_code)]
use std::hint::black_box;

pub mod map;
pub use map::L1Map;
pub use outcomes::{Closed, Closeds, Error, Outcome, Outcomes, keep as keep_users};
pub type Address = [u8; 20];

macro_rules! outside {
    ($($(#[$m:meta])* fn $name:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $($(#[$m])*
        #[inline(never)]
        pub fn $name($($a: $t),*) -> $r {
            black_box(($($a,)*));
            assert!(black_box(true));
            black_box(None).unwrap()
        })*
    };
}
outside! {
    /// 0x3c07600: 0 for a listed token.
    fn token_class(outcomes: &Outcomes, token: u64) -> Class;
    /// 0x2f04f70
    fn annotation_info(row: &Annotation) -> AnnotationInfo;
    /// 0x2f173b0
    fn named(id: u64, questions: &Questions, spot: &Spot) -> Result<Option<Named>, Error>;
    /// 0x420db30
    fn deployer(name: &str, outcomes: &Outcomes) -> Result<Address, Error>;
    /// 0x2f175e0
    fn deployer_limits(user: &Address, outcomes: &Outcomes) -> (u64, u64);
    /// 0x2f17210
    fn closed_info(id: u64, row: &Closed) -> ClosedInfo;
    /// 0x2f0f3b0
    fn reserve_state(token: u64, lending: &Lending, spot: &Spot) -> ReserveState;
}

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Class {
    Listed,
    Hidden,
    Settled,
}

#[repr(C)]
pub struct Chain {
    pub pad0: [u64; 18],
    /// +0x90
    pub spot: Spot,
    /// +0x438
    pub questions: Questions,
    pub pad2: [u64; 17],
    /// +0x4c8
    pub closed: Closeds,
    pub pad3: [u64; 44],
    /// +0x670
    pub lending: Lending,
}
#[repr(C)]
pub struct Spot {
    pub pad: [u64; 3],
    /// +0x18
    pub tokens: Vec<Token>,
    pub pad1: [u64; 3],
    /// +0x48
    pub outcomes: Outcomes,
    pub pad2: [u64; 62],
}
#[repr(C)]
pub struct Token {
    pub head: [u64; 16],
    /// +0x80
    pub annotation: Option<Annotation>,
    pub rest: [u64; 15],
}
pub struct Annotation {
    pub first: String,
    pub second: String,
    pub third: Option<String>,
    pub list: Vec<String>,
}
pub struct AnnotationInfo {
    pub first: String,
    pub second: String,
    pub third: Option<String>,
    pub list: Vec<String>,
}
#[repr(C)]
pub struct Questions {
    pub words: [u64; 1],
}
/// 0x58-byte description of a closed outcome. The release of the map may unwind.
#[repr(C)]
pub struct ClosedInfo {
    pub name: String,
    pub text: String,
    pub rest: [u64; 2],
    pub named: std::collections::BTreeMap<u64, [u64; 2]>,
}
pub enum Kind {
    Outcome(u64),
    Question(u64),
}
pub struct Named {
    pub kind: Kind,
    pub name: String,
    pub description: String,
}
#[repr(C)]
pub struct Lending {
    pub pad: [u64; 11],
    /// +0x58
    pub reserves: L1Map<u64, [u64; 22]>,
}
pub struct ReserveState(pub [u64; 12]);

impl Spot {
    pub fn listed(&self, token: u64) -> Result<u64, Error> {
        if token < self.tokens.len() as u64 && token_class(&self.outcomes, token) == Class::Listed {
            Ok(token)
        } else {
            Err(Error::UnknownToken)
        }
    }
    pub fn info(&self, token: u64) -> &Token {
        self.tokens.get(token as usize).unwrap()
    }
}
impl Lending {
    /// Another user of both searches in this crate, so that they stay functions of their own.
    #[inline(never)]
    pub fn row(&self, token: u64) -> Option<&[u64; 22]> {
        self.reserves.get(&token)
    }
    pub fn reserve(&self, token: u64) -> Result<(), Error> {
        if self.reserves.contains_key(&token) { Ok(()) } else { Err(Error::Lending(0)) }
    }
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(offset_of!(Chain, spot) == 0x90 && offset_of!(Chain, spot.tokens) == 0xa8);
    assert!(offset_of!(Chain, spot.outcomes) == 0xd8 && offset_of!(Chain, spot.outcomes.rows) == 0x1b0);
    assert!(offset_of!(Chain, spot.outcomes.next) == 0x240 && offset_of!(Chain, questions) == 0x438);
    assert!(offset_of!(Chain, closed) == 0x4c8 && offset_of!(Chain, lending) == 0x670 && offset_of!(Chain, lending.reserves) == 0x6c8);
    assert!(size_of::<Token>() == 0x158 && offset_of!(Token, annotation) == 0x80);
    assert!(size_of::<Outcome>() == 0x68 && size_of::<Named>() == 0x40);
    assert!(size_of::<Error>() == 0x70 && align_of::<Error>() == 16);
    assert!(size_of::<Result<ReserveState, Error>>() == 0x70 && size_of::<AnnotationInfo>() == 0x60);
};
