use two_body_row::*;
fn main() {
    let build = (collect as fn(_) -> _, ring as fn(_) -> _);
    std::hint::black_box((build, remove as fn(&mut _, &_) -> _,));
}
