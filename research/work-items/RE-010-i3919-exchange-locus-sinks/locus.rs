#![forbid(unsafe_code)]
use serde::Serialize;
#[derive(PartialEq, Default, Serialize)]
pub struct Time(chrono::NaiveDateTime);
fn omit<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}
#[derive(PartialEq, Default, Serialize)]
pub struct Stamp {
    #[serde(skip_serializing_if = "omit")]
    n: u64,
    #[serde(skip_serializing_if = "omit")]
    t: Time,
}
