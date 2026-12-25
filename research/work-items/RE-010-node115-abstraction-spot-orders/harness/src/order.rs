//! A spot order as one value, handed to the action by move.
use crate::abstraction::spot_order;
use crate::state::*;
use base_l1::{L1Err, User};
use std::hint::black_box;
#[repr(C)]
pub struct SpotOrder<'a> { pub words: OrderWords, pub extra: OrderExtra, pub who: &'a User, pub source: &'a Source }
#[cfg(not(any(c1, c2)))] macro_rules! open { ($o:ident, $w:ident, $e:ident) => { let ($w, $e) = ($o.words, $o.extra); } }
#[cfg(c1)] macro_rules! open { ($o:ident, $w:ident, $e:ident) => { let SpotOrder { words: $w, extra: $e, .. } = $o; } }
#[cfg(c2)] macro_rules! open { ($o:ident, $w:ident, $e:ident) => { let $w = $o.words; let $e = $o.extra; } }
impl SpotOrder<'_> {
    pub fn place(self, s: &mut Exchange) -> Result<SpotPlaced, L1Err> { #[cfg(d1)] { let (who, source) = (self.who, self.source); return spot_order(self.words, *who, self.extra, s, *source); } #[cfg(not(d1))] spot_order(self.words, *self.who, self.extra, s, *self.source) }
    pub fn run(self, s: &mut Exchange) -> Result<SpotPlaced, L1Err> { s.enter(); #[cfg(d1)] let r = { let (who, source) = (self.who, self.source); spot_order(self.words, *who, self.extra, s, *source) }; #[cfg(not(d1))] let r = spot_order(self.words, *self.who, self.extra, s, *self.source); s.leave(); r }
    pub fn run_ok(self, s: &mut Exchange) -> Result<Result<SpotPlaced, L1Err>, L1Err> { s.enter(); let r = Ok(spot_order(self.words, *self.who, self.extra, s, *self.source)); s.leave(); r }
}
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
