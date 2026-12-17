#[derive(Serialize)]
#[serde(rename = "Token")]
pub struct VoteToken(pub u64);
pub struct InputToken(pub VoteToken);
impl Serialize for InputToken {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_token((self.0).0, serializer)
    }
}
#[inline(never)]
fn write_token<S: serde::Serializer>(value: u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_newtype_struct("Unvalidated", &VoteToken(value))
}
