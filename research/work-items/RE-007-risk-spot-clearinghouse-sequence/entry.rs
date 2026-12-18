#[path = "src/lib.rs"]
mod state;
use state::*;
#[cfg(not(test))]
fn main() {
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<Token, Wei> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        <std::collections::btree_set::IntoIter<User> as Iterator>::next as *const (),
    );
    std::hint::black_box(state::read as fn(_) -> _);
    std::hint::black_box(
        <rmp_serde::decode::Error as serde::de::Error>::invalid_length
            as fn(usize, &dyn serde::de::Expected) -> _,
    );
    #[cfg(retain)]
    std::hint::black_box(<std::collections::btree_map::IntoIter<exch::Date, book::AddCrossScaledVlm> as Iterator>::next as *const ());
}
