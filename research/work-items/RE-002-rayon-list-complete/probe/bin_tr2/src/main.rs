use rayon::prelude::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Summary<T, const M: usize> {
    prefix: [u64; 3],
    rows: T,
    suffix: [u64; M],
}

fn gather<T: Send>(items: Vec<Option<T>>) -> Vec<T> {
    items.into_par_iter().filter_map(|x| x).collect()
}

fn main() {
    hl_i3929_tr2_lib::roots();
    std::hint::black_box(gather::<Summary<Vec<[u64; 9]>, 7>> as fn(_) -> _);
    std::hint::black_box(gather::<Summary<Option<Vec<[u64; 2]>>, 2>> as fn(_) -> _);
    std::hint::black_box(gather::<[u8; 20]> as fn(_) -> _);
    std::hint::black_box(gather::<[u64; 258]> as fn(_) -> _);
}

const _: () = {
    assert!(size_of::<Summary<Vec<[u64; 9]>, 7>>() == 104);
    assert!(size_of::<Summary<Option<Vec<[u64; 2]>>, 2>>() == 64);
    assert!(size_of::<[u64; 258]>() == 2064);
};
