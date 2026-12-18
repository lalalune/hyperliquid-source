// The caller supplies the newtype name at the observed out-of-line boundary.
pub struct Time(pub chrono::NaiveDateTime);

#[inline(never)]
pub fn write_time<S: Serializer>(
    s: S,
    name: &'static str,
    value: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, value)
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_time(s, "Time", &self.0)
    }
}

// A second serializer client keeps the name dynamic across the call boundary.
pub struct NamedTime(pub &'static str, pub Time);

impl Serialize for NamedTime {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_time(s, self.0, &self.1.0)
    }
}
