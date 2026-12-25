//! Fixed-size bytes.
use serde::{Serialize, Serializer};

#[derive(Clone, Copy)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);
impl<const N: usize> Serialize for FixedBytes<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            let mut text = [0u8; 66];
            impl_serde::serialize::serialize_raw(&mut text, &self.0, s)
        } else {
            s.serialize_bytes(&self.0)
        }
    }
}
