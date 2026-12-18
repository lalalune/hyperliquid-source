// SPDX-License-Identifier: MIT
#[derive(Clone, Copy, Debug, Serialize, Default, PartialEq)]
pub struct Time(pub chrono::NaiveDateTime);

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Timed {
    #[serde(skip_serializing_if = "epoch")]
    pub t: Time,
}

fn epoch<T: Default + PartialEq>(value: &T) -> bool {
    value == &T::default()
}
