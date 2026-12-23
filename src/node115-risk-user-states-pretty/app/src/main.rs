#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let r = std::hint::black_box(0usize) as *const Vec<book::Position>;
    if !r.is_null() {
        println!("{}", book::write_positions(unsafe { &*r }));
    }
    // Never true: the writers are only instantiated here, nothing is executed on purpose.
    let q = std::hint::black_box(0usize) as *const book::ChCompany;
    if !q.is_null() {
        println!("{}", book::write_company(unsafe { &*q }));
    }
    let p = std::hint::black_box(0usize) as *const book::Clearinghouse;
    if !p.is_null() {
        println!("{}", book::write(unsafe { &*p }));
    }
}
