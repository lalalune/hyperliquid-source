use shared_list::*;
fn main() {
    let build = (collect as fn(_) -> _, ring as fn(_) -> _);
    std::hint::black_box((build, remove as fn(&mut _, &_) -> _, x_big as fn(&mut _)));
}
