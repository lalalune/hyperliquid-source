#[derive(Clone, Copy)]
pub struct HexAddress(pub [u8; 20]);
impl Serialize for HexAddress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0u8; 42], &self.0, serializer)
    }
}
