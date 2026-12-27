// SPDX-License-Identifier: MIT
// Only the tag constructed in the row lookup is supported.
impl std::fmt::Debug for ActionError {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl std::fmt::Display for ActionError {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPerpDex => f.write_str("Invalid perp DEX"),
            _ => Err(std::fmt::Error),
        }
    }
}
