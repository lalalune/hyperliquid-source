//! Stand-ins for types from other modules. Only sizes, values and the calls they cause are claimed.
use std::fmt;

#[derive(Debug, Clone, Copy)]
pub enum VisorKind {
    HlVisor,
    PublisherVisor,
}

/// Goes over the variants, written like the iterators that `strum` derives.
pub struct VisorKindIter {
    index: usize,
    back: usize,
}

impl Iterator for VisorKindIter {
    type Item = VisorKind;

    #[inline]
    fn next(&mut self) -> Option<VisorKind> {
        let index = self.index + 1;
        if index + self.back > 2 {
            self.index = 2;
            return None;
        }
        self.index = index;
        match index - 1 {
            0 => Some(VisorKind::HlVisor),
            1 => Some(VisorKind::PublisherVisor),
            _ => None,
        }
    }
}

impl VisorKind {
    #[inline]
    pub fn iter() -> VisorKindIter {
        VisorKindIter { index: 0, back: 0 }
    }
}

/// Stand-in for 0x5aab090.
impl fmt::Display for VisorKind {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}!")
    }
}

/// Only the value 3 has a use here.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Chain {
    C0,
    C1,
    C2,
    C3,
}

/// Only the value 2 has a use here.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    M0,
    M1,
    M2,
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
