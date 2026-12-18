use hl_i3929_tr2_lib::{select,Row};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn dispatch<const A: usize, const B: usize>(tag: bool, left: [u64; A], right: [u64; B]) -> (Row,Row) {
    rayon::join(move || { std::hint::black_box(tag); select(left) }, move || select(right))
}

fn main() {
    std::hint::black_box(dispatch::<8,8> as fn(_,_,_) -> _);
    std::hint::black_box(dispatch::<12,12> as fn(_,_,_) -> _);
}
