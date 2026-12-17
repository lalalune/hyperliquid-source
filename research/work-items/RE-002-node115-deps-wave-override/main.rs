mod select;
fn main() {
    std::hint::black_box(select::select as *const ());
}
