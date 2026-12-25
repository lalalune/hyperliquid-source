//! Other users of the same drop code. Not compared.
use base::{engine::*, liner::*, state::*, Owned};
use std::sync::{atomic::AtomicU64, Arc};

macro_rules! drops { ($($name:ident $t:ty)*) => { $(
    #[inline(never)]
    pub fn $name(a: $t, b: $t) { base::work(&a); drop(a); base::work(&b); }
)* } }
drops!(d0 Box<State> d1 Box<Fast> d2 Setup d3 Engine<Box<Fast>> d4 crate::node::FastLock d5 Liner d6 Slow d7 Shared d8 Digests d9 State
    e0 Arc<AtomicU64> e1 Arc<crate::node::FastLock> e2 Arc<Shared> e3 Store<u64, Owned> e4 Store<u32, Owned> e5 Fast);
