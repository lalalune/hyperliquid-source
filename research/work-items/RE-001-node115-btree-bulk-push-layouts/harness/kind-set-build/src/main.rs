use kind_set_build::*;
fn main() {
    let build = (collect as fn(_) -> _, ring as fn(_) -> _);
    std::hint::black_box((build, x_set as fn(_, &mut _)));
}
