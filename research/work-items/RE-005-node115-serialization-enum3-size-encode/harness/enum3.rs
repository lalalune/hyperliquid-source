use bincode_fork::*;

/// Three-variant enum; only the first variant carries data, so the tag widens to u64.
pub enum E {
    A(u64, u64),
    B,
    C,
}

impl Encode for E {
    fn encode<En: Encoder>(&self, e: &mut En) -> Result<(), EncodeError> {
        match self {
            E::A(a, b) => {
                0u32.encode(e)?;
                a.encode(e)?;
                b.encode(e)?;
                Ok(())
            }
            E::B => { 1u32.encode(e)?; Ok(()) },
            E::C => { 2u32.encode(e)?; Ok(()) },
        }
    }
}

/// Reference wrapper; its encode is the compiled #115 window (0x2e374e0).
pub struct R<'a>(pub &'a E);
impl<'a> Encode for R<'a> {
    #[inline(never)]
    fn encode<En: Encoder>(&self, e: &mut En) -> Result<(), EncodeError> {
        self.0.encode(e)
    }
}

pub fn go(r: &R<'_>, e: &mut EncoderImpl<SizeWriter, Configuration>) -> Result<(), EncodeError> {
    r.encode(e)
}
