//! A value from outside that is checked after decoding.
use crate::weigh::{steps, steps_100, Weigh};
use serde::Serialize;

#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);

impl Weigh for Unvalidated<u64> {
    #[inline(never)]
    fn weigh(&self, w: &mut [u64; 16]) {
        steps_100!(w);
    }
}
