#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let s = || sig::NmPair { n: std::cell::Cell::new(1), m: sig::M(std::num::NonZeroU64::new(2 + 1).unwrap()) };
    let v = std::hint::black_box(sig::Outer { a: 1, s: s(), v: vec![s()], c0: sig::C0 { n0: sig::N(std::num::NonZeroU64::new(1).unwrap()), m0: sig::M(std::num::NonZeroU64::new(0 + 1).unwrap()), z: 0 }, c1: sig::C1 { n1: sig::N(std::num::NonZeroU64::new(2).unwrap()), m1: sig::M(std::num::NonZeroU64::new(1 + 1).unwrap()), z: 0 }, c2: sig::C2 { n2: sig::N(std::num::NonZeroU64::new(3).unwrap()), m2: sig::M(std::num::NonZeroU64::new(2 + 1).unwrap()), z: 0 }, c3: sig::C3 { n3: sig::N(std::num::NonZeroU64::new(4).unwrap()), m3: sig::M(std::num::NonZeroU64::new(3 + 1).unwrap()), z: 0 }, c4: sig::C4 { n4: sig::N(std::num::NonZeroU64::new(5).unwrap()), m4: sig::M(std::num::NonZeroU64::new(4 + 1).unwrap()), z: 0 }, c5: sig::C5 { n5: sig::N(std::num::NonZeroU64::new(6).unwrap()), m5: sig::M(std::num::NonZeroU64::new(5 + 1).unwrap()), z: 0 }, c6: sig::C6 { n6: sig::N(std::num::NonZeroU64::new(7).unwrap()), m6: sig::M(std::num::NonZeroU64::new(6 + 1).unwrap()), z: 0 }, c7: sig::C7 { n7: sig::N(std::num::NonZeroU64::new(8).unwrap()), m7: sig::M(std::num::NonZeroU64::new(7 + 1).unwrap()), z: 0 } });
    println!("{}", sig::write(&v));
}
