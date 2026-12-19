//! Independently authored rebuild attempt (MIT) of the node #115 median 0x452aec0, used by the
//! oracle price computation 0x38b97a0 (and six other callers). Compared by
//! research/work-items/RE-007-i3916-risk-median-rebuild/verify.py. The module and function
//! names are inferences; `sort_by(Ord::cmp)` and `sort_by(|a, b| a.cmp(b))` give the same
//! instructions once linked.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod stats {
    pub fn median(xs: &[u64]) -> u64 {
        let mut v = xs.to_vec();
        v.sort_by(Ord::cmp);
        let n = v.len();
        if n == 0 {
            return 0;
        }
        if n % 2 == 1 {
            v[n / 2]
        } else {
            let b = v[n / 2];
            match v.get(n / 2 - 1) {
                Some(&a) => a.midpoint(b),
                None => 0,
            }
        }
    }
}

fn main() {
    let v: Vec<u64> = std::env::args().map(|a| a.len() as u64).collect();
    println!("{}", stats::median(&v));
    println!("{}", stats::median(std::hint::black_box(&v[1..])));
    println!("{}", stats::median(std::hint::black_box(&v[..1])));
}
