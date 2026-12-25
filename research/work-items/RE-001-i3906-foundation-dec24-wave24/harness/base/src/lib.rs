//! Clean-room model of parts of the node's base crate. MIT.
pub mod arguments;
pub mod build_mode;
pub mod calendar_hour;
pub mod fu;
pub mod liner_date;
pub mod number;
pub mod time {
    pub use chrono::NaiveDateTime;
}
pub mod clock;
pub mod registration;
pub mod ren;
pub mod script;
pub mod text;
