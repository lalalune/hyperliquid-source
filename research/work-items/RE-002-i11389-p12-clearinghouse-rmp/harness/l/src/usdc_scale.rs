use super::*;
/// p12: [f64, 0] tuple struct, as in RE-002-i11389-usdc-ntl-scale-rmp.
#[derive(Ser, PartialEq)]
pub struct UsdcNtlScaleSerde(pub f64, pub u64);
#[derive(Clone, Copy, PartialEq)]
pub struct UsdcNtlScale(pub f64);
impl Serialize for UsdcNtlScale {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { UsdcNtlScaleSerde(self.0, 0).serialize(s) }
}
