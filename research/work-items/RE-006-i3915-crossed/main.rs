use crossed_fmt as c;
fn main() {
    std::hint::black_box(c::book_a as fn(_, _) -> _);
    std::hint::black_box(c::book_b as fn(_, _) -> _);
}
