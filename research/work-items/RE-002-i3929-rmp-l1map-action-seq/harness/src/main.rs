use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() {
    std::hint::black_box((vg::abw as fn(&_, &mut _) -> _, vg::avv as fn(&_) -> _, vg::aown as fn(&_) -> _));
    let p: *const vg::act::vote_global::VoteGlobalAction = std::hint::black_box(std::ptr::null());
    if !p.is_null() {
        let a = unsafe { &*p };
        let mut w = std::io::BufWriter::new(std::fs::File::create("x").unwrap());
        vg::bw(a, &mut w).unwrap();
        std::hint::black_box(vg::vv(a));
    }
}
