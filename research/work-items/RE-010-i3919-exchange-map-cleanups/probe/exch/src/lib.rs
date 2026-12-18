//! Linux #115 exchange map collectors. Reuse the String-keyed entry and
//! residual layout. The outcome shunt carries one additional machine word.
#[path = "../../../../RE-010-i3919-exchange-l1map-try-collect-outlined/probe/exch/src/lib.rs"]
pub mod vote;
use base::l1x::L1Map;
use vote::E;

type Value = (u64, String);
pub struct OutcomeIter(pub String, pub [u64; 7]);
unsafe extern "Rust" {
    fn outcome_next(it: &mut OutcomeIter) -> Option<Result<(u64, Value), E>>;
}

impl Iterator for OutcomeIter {
    type Item = Result<(u64, Value), E>;

    fn next(&mut self) -> Option<Self::Item> {
        unsafe { outcome_next(self) }
    }
}

#[unsafe(no_mangle)]
pub fn outcomes(it: OutcomeIter) -> Result<L1Map<u64, Value>, E> {
    it.collect()
}
