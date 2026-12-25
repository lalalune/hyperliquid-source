//! The rolling line writer of the base crate, with the record writer in the same crate as in #115.
#![allow(dead_code)]
use node115_base::{build_mode, liner_date};
#[path = "../../../../../../src/node115-base/src/cadence.rs"]
mod cadence;
pub mod daily_liner;
mod liner;
#[path = "../../../../../../src/node115-base/src/record_writer.rs"]
pub mod record_writer;
