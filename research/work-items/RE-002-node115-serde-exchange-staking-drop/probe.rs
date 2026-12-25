use state::*;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) {
    for row in m {
        black_box(row);
    }
}
#[inline(never)]
fn keys<K>(m: BTreeSet<K>) {
    for k in m {
        black_box(k);
    }
}
#[unsafe(no_mangle)]
pub fn exercise() {
    black_box(core::ptr::drop_in_place::<CStaking> as unsafe fn(*mut _));
    black_box(core::ptr::drop_in_place::<EpochTracker<CValidatorStakes>> as unsafe fn(*mut _));
    #[cfg(not(no_walks))]
    {
        black_box(keys::<CValidator> as fn(_));
        black_box(walk::<CSigner, Time> as fn(_));
        black_box(walk::<CSigner, RetiredSigner> as fn(_));
        black_box(walk::<CValidator, Wei> as fn(_));
        black_box(walk::<User, StakingUserState> as fn(_));
        black_box(walk::<CValidator, CValidatorState> as fn(_));
    }
}
