#[path = "../../../src/node115-risk-position-readers/connected/src/lib.rs"]
mod connected;
fn main() {
    std::hint::black_box(update::<20> as fn(&mut _, _));
    std::hint::black_box(update::<16> as fn(&mut _, _));
    std::hint::black_box(connected::Clearinghouse::user_szi as fn(&_, &_, _) -> _);
    std::hint::black_box(connected::Clearinghouse::user_position_f30 as fn(&_, _, &_) -> _);
}
#[inline(never)]
fn update<const N: usize>(
    map: &mut indexmap::IndexMap<connected::User<N>, connected::UserState>,
    key: connected::User<N>,
) {
    std::hint::black_box(map.get_mut(&key));
    std::hint::black_box(map.get_full(&key));
    std::hint::black_box(map.entry(key).or_default());
}
