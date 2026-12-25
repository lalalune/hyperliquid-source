// Appended to the crate root by build.sh.
pub mod users;

/// Outside users: which of these functions stay calls in Action's destructor depends on them.
/// cfg control_set_iter and control_r are the controls of run.sh.
#[inline(never)]
pub fn retain() {
    use std::collections::{btree_map, BTreeSet};
    use std::hint::black_box;
    type Coin = unvalidated::Unvalidated<vote_global::PerpCoin>;
    black_box(std::ptr::drop_in_place::<Action> as *const ());
    black_box(std::ptr::drop_in_place::<vote_global::VoteGlobalAction> as *const ());
    black_box(btree_map::IntoIter::<types::Address, ()>::next as *const ());
    #[cfg(control_set_iter)]
    black_box(std::collections::btree_set::IntoIter::<types::Asset>::next as *const ());
    black_box(std::ptr::drop_in_place::<Option<types::DecimalString>> as *const ());
    users::weight();
    black_box(std::ptr::drop_in_place::<deploy::RegisterAssetRequest2> as *const ());
    #[cfg(control_r)]
    black_box(std::ptr::drop_in_place::<deploy::RegisterAssetRequest> as *const ());
    black_box(std::ptr::drop_in_place::<validator::CValidatorProfile> as *const ());
    black_box(users::dispose::<types::Address, BTreeSet<types::Asset>> as fn(_, _) -> _);
    black_box(users::rows::<types::Hash, types::Signature> as fn(_) -> _);
    // Second users of three coin-keyed BTreeMap destructors (they stay calls) and none of their owned iterators.
    black_box(users::dispose::<Coin, unvalidated::Unvalidated<vote_global::MarginTableId>> as fn(_, _) -> _);
    black_box(users::dispose::<Coin, vote_global::MarginMode> as fn(_, _) -> _);
    black_box(users::dispose::<Coin, Option<u64>> as fn(_, _) -> _);
}
