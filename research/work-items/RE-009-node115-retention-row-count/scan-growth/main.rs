#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../scan-ownership/probe.rs"]
mod probe;

#[repr(align(32))]
pub struct Wide(pub u8);

#[unsafe(no_mangle)]
pub fn append_wide(rows: &mut Vec<Wide>, row: Wide) {
    rows.push(row)
}

fn main() {
    std::hint::black_box(probe::discovery::scan as *const ());
    std::hint::black_box(probe::other_layout as *const ());
    std::hint::black_box(append_wide as *const ());
    let dir = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    check_growth(&dir);
}

#[inline(never)]
fn check_growth(dir: &std::path::Path) {
    use probe::discovery::{Candidate, ScanError, scan};
    assert_eq!((size_of::<Candidate>(), align_of::<Candidate>()), (32, 8));
    assert!(matches!(scan(dir), Err(ScanError::NoComplete(_))));
    for n in 1..=33 {
        let path = dir.join(n.to_string());
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("CHECKPOINT_COMPLETE_EVMSTATE"), []).unwrap();
        let mut rows = scan(dir).unwrap();
        assert_eq!(rows.len(), n);
        assert_eq!(rows.capacity(), n.next_power_of_two().max(4));
        let original = (rows.as_ptr(), rows.capacity());
        // Both sizes are rejected before allocation. First exceeds the
        // signed layout bound, second wraps size_t on multiplication.
        for total in [1usize << 58, 1usize << 59] {
            assert!(rows.try_reserve_exact(total - n).is_err());
            assert_eq!((rows.as_ptr(), rows.capacity()), original);
            assert!(rows.iter().map(|r| r.height).eq((1..=n as u64).rev()));
        }
        if n == 1 || n - 1 >= 4 && (n - 1).is_power_of_two() {
            println!(
                "rows {n} capacity {} bytes {}",
                rows.capacity(),
                rows.capacity() * 32
            );
        }
    }
}
