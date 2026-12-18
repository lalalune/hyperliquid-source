use carrier::Pair;
use std::{hint::black_box as keep, ptr::drop_in_place as drop, vec::IntoIter};
fn main() {
    carrier::retain_arcs();
    keep(drop::<Pair> as *const ());
    keep(drop::<IntoIter<Pair>> as *const ());
}
