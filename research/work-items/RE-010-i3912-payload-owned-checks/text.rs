#![forbid(unsafe_code)]

// A separate translation unit for the owned field clone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text(pub String);
