//! JSON readers of state records in one library: the set of pending agent removals is compared, the other readers share its codegen unit.
use fam_a_decode::*;
use std::collections::BTreeSet;

/// Build device: two more users of the `io::Error` drop in the unit of the reader (after RE-006-i3915-book-json-second-band).
mod second {
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait KeepIoDrop {
        fn one<T>(&mut self, e: std::io::Error);
        fn two<T>(&mut self, e: [std::io::Error; 2]);
    }
    impl KeepIoDrop for Reader {
        #[inline(never)]
        fn one<T>(&mut self, e: std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
        #[inline(never)]
        fn two<T>(&mut self, e: [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
    }
    pub fn keep() {
        std::hint::black_box(<Reader as KeepIoDrop>::one::<u8> as *const ());
        std::hint::black_box(<Reader as KeepIoDrop>::two::<u8> as *const ());
    }
}

pub fn run(b: &[u8]) {
    contexts::<misc::ActionDelayer>(b);
    contexts::<exchange::PriorityTracker>(b);
    contexts::<BTreeSet<(u8, usize)>>(b);
    contexts::<BTreeSet<(Address, Time)>>(b);
    contexts::<BTreeSet<User>>(b);
    second::keep();
}
