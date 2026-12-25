#![no_std]

//! Exact variant-name visitor for node #115 `IndexedArtifactContentSerde`.
//!
//! Includes the unknown-name diagnostic. The enum entry, variant
//! seed, object access, struct payload bodies, and allocated error objects are
//! outside this crate's scope.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IndexedArtifactVariant {
    NodeMetadata = 0,
    VisorMetadata = 1,
    HotfixMetadata = 2,
    NodeArtifact = 3,
    PublisherBinaryMetadata = 4,
}

impl IndexedArtifactVariant {
    pub const ALL: [Self; 5] = [
        Self::NodeMetadata,
        Self::VisorMetadata,
        Self::HotfixMetadata,
        Self::NodeArtifact,
        Self::PublisherBinaryMetadata,
    ];

    pub const fn index(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::NodeMetadata => "NodeMetadata",
            Self::VisorMetadata => "VisorMetadata",
            Self::HotfixMetadata => "HotfixMetadata",
            Self::NodeArtifact => "NodeArtifact",
            Self::PublisherBinaryMetadata => "PublisherBinaryMetadata",
        }
    }

    /// Match the complete, case-sensitive variant spelling.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "NodeMetadata" => Some(Self::NodeMetadata),
            "VisorMetadata" => Some(Self::VisorMetadata),
            "HotfixMetadata" => Some(Self::HotfixMetadata),
            "NodeArtifact" => Some(Self::NodeArtifact),
            "PublisherBinaryMetadata" => Some(Self::PublisherBinaryMetadata),
            _ => None,
        }
    }
}

/// The rejected spelling, borrowed until the diagnostic is formatted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownVariant<'a>(&'a str);

impl<'a> TryFrom<&'a str> for IndexedArtifactVariant {
    type Error = UnknownVariant<'a>;

    fn try_from(name: &'a str) -> Result<Self, Self::Error> {
        Self::from_name(name).ok_or(UnknownVariant(name))
    }
}

impl core::fmt::Display for UnknownVariant<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unknown variant `{}`, expected one of ", self.0)?;
        let [first, rest @ ..] = IndexedArtifactVariant::ALL;
        write!(f, "`{}`", first.name())?;
        for variant in rest {
            write!(f, ", `{}`", variant.name())?;
        }
        Ok(())
    }
}
