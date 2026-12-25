use state::{book::*, User};
use std::{
    collections::{btree_map::IntoIter, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
};
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
type Px = <SpotMarket as Market>::Px;
#[unsafe(no_mangle)]
pub fn exercise() {
    black_box(drop_in_place::<Book<SpotMarket>> as *const ());
    black_box(drop_in_place::<IntoIter<Px, Level<SpotMarket>>> as *const ());
    black_box(IntoIter::<Px, Level<SpotMarket>>::next as *const ());
    black_box(drop_in_place::<VecDeque<(Px, Level<SpotMarket>)>> as *const ());
    black_box(drop_in_place::<VecDeque<(User, BookUserState<SpotMarket>)>> as *const ());
}
