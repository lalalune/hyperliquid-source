use std::hint::black_box;
fn main() {
    black_box(calc::add_in_place as *const ());
    black_box(calc::add_one as *const ());
    black_box(calc::add_twice as *const ());
    black_box(calc::pow_in_place as *const ());
    black_box(calc::pow_twice as *const ());
    black_box(calc::twice_pow as *const ());
    black_box(batch::add_all as *const ());
    black_box(batch::combine as *const ());
    black_box(batch::fold_power as *const ());
    black_box(batch::square as *const ());
}
