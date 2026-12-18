use state::*;
use std::collections::{BTreeMap, btree_map::IntoIter};
use std::hint::black_box;
use std::ptr::drop_in_place;

fn main() {
    black_box(drop_in_place::<book::SpotUserState> as *const ());
    black_box(IntoIter::<Token, exch::UserBalance>::next as *const ());
    #[cfg(days)]
    black_box(drop_in_place::<BTreeMap<exch::Date, book::AddCrossScaledVlm>> as *const ());
}
