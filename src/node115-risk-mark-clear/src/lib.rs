//! Target-grounded layout and display types for the 0x366cc80 rebuild.
//! Only the owner prefix through the diagnostic vector is modeled.
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Price {
    pub asset: u64,
    pub multiplier: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    Oracle = 0,
    Reference = 1,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Oracle => "oracle",
            Self::Reference => "reference",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OracleKind {
    Spot = 0,
    Mark = 1,
    ExternalPerp = 2,
}

impl fmt::Display for OracleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Spot => "Spot",
            Self::Mark => "Mark",
            Self::ExternalPerp => "ExternalPerp",
        })
    }
}

/// #115 offsets: Spot +0x00, Mark +0x18, External +0x30,
/// source +0x48 and Vec<String> +0x50. Unknown fields after +0x68 are excluded.
#[repr(C)]
pub struct Owner {
    pub spot: Vec<Price>,
    pub mark: Vec<Price>,
    pub external: Vec<Price>,
    pub source: Source,
    pub messages: Vec<String>,
}

/// Full asset key to the displayed u32, including the DEX offset and invalid sentinel.
pub fn mapped_asset(asset: u64) -> u32 {
    if asset > 9_999 {
        if asset > 99_899_999 {
            u32::MAX
        } else {
            (asset + 100_000) as u32
        }
    } else {
        asset as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn owner_prefix_matches_the_observed_offsets() {
        assert_eq!(size_of::<Price>(), 16);
        assert_eq!(align_of::<Price>(), 8);
        assert_eq!(offset_of!(Owner, spot), 0x00);
        assert_eq!(offset_of!(Owner, mark), 0x18);
        assert_eq!(offset_of!(Owner, external), 0x30);
        assert_eq!(offset_of!(Owner, source), 0x48);
        assert_eq!(offset_of!(Owner, messages), 0x50);
        assert_eq!(size_of::<Owner>(), 0x68);
    }

    #[test]
    fn display_labels_match_the_target_literals() {
        assert_eq!(Source::Oracle.to_string(), "oracle");
        assert_eq!(Source::Reference.to_string(), "reference");
        assert_eq!(OracleKind::Spot.to_string(), "Spot");
        assert_eq!(OracleKind::Mark.to_string(), "Mark");
        assert_eq!(OracleKind::ExternalPerp.to_string(), "ExternalPerp");
    }
}
