
// Appended to the crate root by build.sh.
pub mod users;

/// Outside users: which of these functions stay calls in Action's destructor depends on them.
#[inline(never)]
pub fn retain() {
    use std::collections::{btree_map, btree_set, BTreeSet};
    use std::hint::black_box;
    type Coin = unvalidated::Unvalidated<vote_global::PerpCoin>;
    black_box(std::ptr::drop_in_place::<Action> as *const ());
    black_box(std::ptr::drop_in_place::<vote_global::VoteGlobalAction> as *const ());
    black_box(btree_map::IntoIter::<types::Address, ()>::next as *const ());
    black_box(btree_set::IntoIter::<types::Asset>::next as *const ());
    users::weight();
    black_box(std::ptr::drop_in_place::<deploy::RegisterAssetRequest2> as *const ());
    black_box(std::ptr::drop_in_place::<deploy::RegisterAssetRequest> as *const ());
    black_box(std::ptr::drop_in_place::<validator::CValidatorProfile> as *const ());
    black_box(users::dispose::<types::Address, BTreeSet<types::Asset>> as fn(_, _) -> _);
    #[cfg(not(no_signatures))]
    black_box(users::rows::<types::Hash, types::Signature> as fn(_) -> _);
    #[cfg(not(no_coin_maps))]
    {
        black_box(users::rows::<Coin, unvalidated::Unvalidated<vote_global::MarginTableId>> as fn(_) -> _);
        black_box(users::rows::<Coin, vote_global::MarginMode> as fn(_) -> _);
        black_box(users::rows::<Coin, Option<unvalidated::Unvalidated<u64>>> as fn(_) -> _);
    }
}
