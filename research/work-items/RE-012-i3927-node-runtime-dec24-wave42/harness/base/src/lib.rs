//! Layout stand-ins. Names are descriptive. Only the map is claimed elsewhere.
use std::sync::Arc;

pub mod l1_map;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Round(pub u64);

#[repr(C)]
pub struct Header { a: [u64; 2], pub round: Round }

#[repr(C)]
pub struct Block { parents: Vec<[u64; 4]>, body: Body }

/// Either a certificate alone or a longer form with a round of its own.
pub enum Body { Long(Long), Short(Certificate) }

/// The first word has room for the tags of the enums around it.
#[repr(C)]
pub struct Certificate { votes: l1_map::L1Map<u64, u64>, pub header: Header, rest: Rest, more: [u64; 4] }

#[repr(C)]
pub struct Long { certificate: Certificate, header: Header, other: Option<Certificate>, tail: [u64; 71] }

/// Its release code is a stand-in that may unwind.
pub struct Rest([u64; 4]);

impl Drop for Rest {
    #[inline(never)]
    fn drop(&mut self) {
        eprintln!("{}", self as *const Self as usize);
    }
}

impl Block {
    #[inline]
    fn version(&self) -> u8 {
        match &self.body { Body::Long(_) => 0, Body::Short(_) => 1 }
    }

    /// The last arm keeps this a function of its own crate until the link.
    pub fn round(&self) -> Round {
        match (self.version(), &self.body) {
            (0, Body::Long(x)) => x.header.round,
            (1, Body::Short(x)) => x.header.round,
            _ => unreachable!(),
        }
    }

    /// The certificate that the block refers to.
    pub fn certificate(&self) -> &Certificate {
        match &self.body {
            Body::Short(x) => x,
            Body::Long(x) => x.other.as_ref().unwrap_or(&x.certificate),
        }
    }
}

/// The release code of this type cannot unwind in the node, so the rows are plain data.
pub type Attachments = Vec<[u64; 3]>;

/// A signed block.
pub struct Signed {
    pub block: Arc<Block>,
    pub attachments: Arc<Attachments>,
}

#[inline]
pub fn next(round: Round) -> Round {
    Round(round.0.saturating_add(1))
}
