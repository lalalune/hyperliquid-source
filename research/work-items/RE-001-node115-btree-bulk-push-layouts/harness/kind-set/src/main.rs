use kind_set::*;
fn main() {
    let build = (collect as fn(_) -> _, ring as fn(_) -> _);
    std::hint::black_box((build, remove as fn(&mut _, &_) -> _, x_set as fn(_, &mut _)));
}
