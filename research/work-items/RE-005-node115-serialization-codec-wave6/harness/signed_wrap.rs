#![forbid(unsafe_code)]
use bincode_fork::*;

pub struct Wrap<T>(pub T);
impl<T: Decode> Decode for Wrap<T> {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?))
    }
}

pub struct Signed<T, S> {
    pub payload: T,
    pub sig: S,
}
impl<T: Decode, S: Decode> Decode for Signed<T, S> {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self {
            sig: Decode::decode(d)?,
            payload: Decode::decode(d)?,
        })
    }
}
