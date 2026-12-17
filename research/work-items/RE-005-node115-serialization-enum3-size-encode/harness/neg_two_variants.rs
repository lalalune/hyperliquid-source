use bincode_fork::*;

/// NEGATIVE: two variants only (tag compare becomes a 4-byte eq-1 test).
pub enum E {
    A(u64, u64),
    B,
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
