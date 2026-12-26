struct Number(f64);
impl serde::Serialize for Number {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit_number(s, self.0)
    }
}

#[inline(never)]
fn emit_number<S: serde::Serializer>(s: S, n: f64) -> Result<S::Ok, S::Error> {
    s.serialize_f64(n)
}

impl serde::Serialize for HardQuorumPolicy {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = s.serialize_struct("HardQuorumPolicy", 2)?;
        fields.serialize_field("q", &Number(self.q))?;
        fields.serialize_field("i", &Number(self.i))?;
        fields.end()
    }
}
