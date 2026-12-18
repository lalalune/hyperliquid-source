// MIT. Only these two tags have display text in this bounded model.
impl core::fmt::Display for L1Error {
    #[inline(never)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownPdi => f.write_str("Invalid perp DEX"),
            Self::E376 => f.write_str("Perp DEX disabled"),
            _ => Err(core::fmt::Error),
        }
    }
}

impl core::fmt::Debug for L1Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self)
    }
}
