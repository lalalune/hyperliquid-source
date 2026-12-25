use serde::Serialize;
#[derive(Serialize)]
struct UsdcNtlScaleSerde(f64, u64);
pub struct Scale(pub f64);
impl Serialize for Scale {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        UsdcNtlScaleSerde(self.0, 0).serialize(s)
    }
}
