// A point in time: two newtypes over chrono's date and time. Included into the crate root or, with `timebook`, into the module of the user records.
#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename = "Time")]
pub struct InnerTime(crate::time::DateTime);
#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time(InnerTime);
