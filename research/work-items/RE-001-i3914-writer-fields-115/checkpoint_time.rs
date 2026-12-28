pub struct Time(pub NaiveDateTime);

impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_time(serializer, "Time", &self.0)
    }
}

#[inline(never)]
fn write_time<S: serde::Serializer>(
    serializer: S,
    key: &'static str,
    value: &NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_newtype_struct(key, value)
}

// A second caller keeps the name argument visible through ThinLTO.
pub struct Dynamic(pub &'static str, pub NaiveDateTime);

impl Serialize for Dynamic {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_time(serializer, self.0, &self.1)
    }
}
