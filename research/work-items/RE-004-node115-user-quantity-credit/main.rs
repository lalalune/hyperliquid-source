fn main() {
    std::hint::black_box(probe::credit as fn(_, _, _, _, _) -> _);
}
