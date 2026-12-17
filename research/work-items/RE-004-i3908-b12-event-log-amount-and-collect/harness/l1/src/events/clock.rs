#![forbid(unsafe_code)]
//! Time of a context.

use super::{Context, Time};

pub fn time(context: &Context) -> Time {
    let mut time = Time([0; 3]);
    time.0.copy_from_slice(&context.time.0);
    time
}
