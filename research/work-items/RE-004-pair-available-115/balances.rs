#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../research/work-items/RE-010-node115-system-full-balance-identity/harness/l1/src/lib.rs"]
mod risk;
use risk::{SpotClearinghouse, SpotUserState, User};
use std::sync::LazyLock;
// Saturating subtraction that reports event 0, generated per quantity type.
macro_rules! impl_qty_sub {
    ($t:ident) => {
        impl $t {
            #[inline(always)]
            pub fn sub_or_alert(self, o: $t) -> u64 {
                self.0.checked_sub(o.0).unwrap_or_else(|| {
                    crate::alert(0);
                    0
                })
            }
        }
    };
}
#[path = "l1/src/qtys/impl_wei.rs"]
mod impl_wei;
use impl_wei::Wei;
static DEFAULT_STATE: LazyLock<SpotUserState> = LazyLock::new(SpotUserState::default);
#[cfg(not(test))]
unsafe extern "Rust" {
    #[track_caller]
    safe fn alert(value: usize);
}
#[inline(always)]
fn free(s: &SpotClearinghouse, user: User, k: usize) -> u64 {
    let state = state(s, user);
    let b = state.balance(k);
    Wei(b.total_wei).sub_or_alert(Wei(b.hold_wei))
}
#[unsafe(no_mangle)]
// Cell preserves the two observed user reads, without asserting the source type.
pub fn available(
    pair: [usize; 2],
    s: &SpotClearinghouse,
    user: &std::cell::Cell<User>,
) -> [u64; 2] {
    let [a, b] = pair;
    [free(s, user.get(), a), free(s, user.get(), b)]
}

#[inline]
fn state<'a>(s: &'a SpotClearinghouse, user: User) -> &'a SpotUserState {
    s.user_states.get(&user).unwrap_or(&DEFAULT_STATE)
}
#[cfg(test)]
mod controls;
#[cfg(test)]
use controls::alert;
