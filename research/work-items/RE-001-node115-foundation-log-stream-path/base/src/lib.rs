//! The node115-base log path sources in a small crate. With four codegen units rustc merges the shared
//! `drop_in_place::<String>` into the unit of `log_path`, which decides the form of the unwind drop at 0x15ae58d.
#[path = "../../../../../src/node115-base/src/liner_date.rs"]
pub mod liner_date;
#[path = "../../../../../src/node115-base/src/log_path.rs"]
pub mod log_path;
#[path = "../../../../../src/node115-base/src/log_settings.rs"]
pub mod log_settings;
