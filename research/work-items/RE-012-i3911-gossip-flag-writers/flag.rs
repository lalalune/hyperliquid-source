// Embedded in the gossip transfer model. The field is copied before the
// separator in each of the three existing tuple encoders. Preserve the
// one-byte aggregate until serialization, then emit one JSON boolean.
#[cfg(direct_bool)]
pub type Flag = bool;

#[cfg(not(direct_bool))]
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Flag([bool; 1]);

#[cfg(not(direct_bool))]
impl From<bool> for Flag {
    fn from(value: bool) -> Self {
        Self([value])
    }
}

#[cfg(not(direct_bool))]
impl Serialize for Flag {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(self.0[0])
    }
}
