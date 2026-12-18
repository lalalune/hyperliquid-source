#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

include!("record.rs");

// Keep the small and over-aligned branches of the shared allocation helper.
#[repr(align(32))]
pub struct Wide(pub [u8; 32]);
pub fn wide(rows: &mut Vec<Wide>, v: Wide) {
    rows.push(v)
}
pub fn small(rows: &mut Vec<u16>, v: u16) {
    rows.push(v)
}
pub fn reserve(rows: &mut Vec<Digest>, n: usize) {
    rows.reserve(n)
}

fn main() {
    std::hint::black_box(append as *const ());
    std::hint::black_box(wide as *const ());
    std::hint::black_box(small as *const ());
    std::hint::black_box(reserve as *const ());
    check();
}

#[inline(never)]
fn check() {
    let mut v = Vec::new();
    assert_eq!((size_of::<Digest>(), align_of::<Digest>()), (2064, 8));
    for n in 1..=33 {
        append(
            &mut v,
            Digest {
                hash: [n; 2048],
                count: 1,
                bytes: 84,
            },
        );
        assert_eq!(v.capacity(), (n as usize).next_power_of_two());
        assert!(v
            .iter()
            .enumerate()
            .all(|(i, d)| d.hash == [(i + 1) as u8; 2048]));
    }
    let initial = (v.as_ptr(), v.len(), v.capacity());
    for size in [isize::MAX as usize / 2064 + 1, usize::MAX / 2064 + 1] {
        assert!(v.try_reserve_exact(size - v.len()).is_err());
        assert_eq!(initial, (v.as_ptr(), v.len(), v.capacity()));
        assert_eq!((v[0].hash[0], v[32].hash[2047]), (1, 33));
    }
    println!("Digest pushes 1..33, capacity 1..64, signed limit and multiply overflow rejected");
}
