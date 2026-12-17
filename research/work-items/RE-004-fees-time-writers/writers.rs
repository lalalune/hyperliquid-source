// SPDX-License-Identifier: MIT
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Time(pub chrono::NaiveDateTime);
#[inline(never)]
fn emit<S: serde::Serializer>(
    s: S,
    name: &'static str,
    t: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit(s, "Time", &self.0)
    }
}
pub struct OtherTime(pub chrono::NaiveDateTime);
impl Serialize for OtherTime {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit(s, "UpdateTime", &self.0)
    }
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Timed {
    #[serde(skip_serializing_if = "epoch")]
    pub t: Time,
}
fn epoch<T: Default + PartialEq>(time: &T) -> bool {
    time == &T::default()
}
