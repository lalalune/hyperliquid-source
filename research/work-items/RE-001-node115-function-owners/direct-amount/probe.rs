pub struct Amount(f64);
impl serde::Serialize for Amount {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&amount::format_amount(self.0))
    }
}
