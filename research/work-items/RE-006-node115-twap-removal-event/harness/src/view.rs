//! Display records of a TWAP: only the call boundary is modelled, the bodies are stand-ins.
use crate::tracker::{Running, SpotMeta, Trigger};
use events::View;
use lookup::Meta;
use std::hint::black_box;

#[inline(never)]
pub fn trigger(twap: &Trigger, meta: &Meta) -> View { black_box((twap, meta)); View { coin: black_box(String::new()), words: black_box([0; 9]), user: twap.user, flags: black_box([true; 3]) } }
#[inline(never)]
pub fn running(twap: &Running, meta: &Meta) -> View { black_box((twap, meta)); View { coin: black_box(String::new()), words: black_box([1; 9]), user: twap.user, flags: black_box([false; 3]) } }
#[inline(never)]
pub fn spot_trigger(twap: &Trigger, meta: &SpotMeta) -> View { black_box((twap, meta)); View { coin: black_box(String::new()), words: black_box([2; 9]), user: twap.user, flags: black_box([true; 3]) } }
#[inline(never)]
pub fn spot_running(twap: &Running, meta: &SpotMeta) -> View { black_box((twap, meta)); View { coin: black_box(String::new()), words: black_box([3; 9]), user: twap.user, flags: black_box([false; 3]) } }
