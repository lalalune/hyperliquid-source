#![forbid(unsafe_code)]
use block_reader_prefix::endpoints;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut cases = 0;
    for n in [0, 1, 2, 7, 8, 15, 16, 31, 32, 255, 256, 4097] {
        let mut prefix = Vec::with_capacity(n + 11);
        prefix.extend((0..n).map(|i| [0, 255, 0x80, 1, 0x45, 0x62][i % 6]));
        for (lo, hi) in [
            (0, 0),
            (0, 1),
            (0xff, 0x100),
            (0x0102_0304_0506_0708, 1 << 63),
            (1 << 63, u64::MAX),
            (u64::MAX, u64::MAX),
        ] {
            let pieces = prefix.chunks(7).map(<[u8]>::to_vec).collect::<Vec<_>>();
            let mut input = black_box(&pieces).concat();
            input.reserve(11);
            let (mut a, b) = endpoints(black_box(input), lo, hi);
            assert!(a <= b);
            for (key, height) in [(&a, lo), (&b, hi)] {
                let mut expected = prefix.clone();
                expected.extend(height.to_le_bytes().into_iter().rev());
                assert_eq!(key, &expected);
                assert_eq!(key.len(), n + 8);
            }
            let saved = b.clone();
            a[0] ^= 0xff;
            assert_ne!(a, b);
            assert_eq!(b, saved);
            cases += 1;
        }
    }
    assert_eq!(cases, 72);
    println!("{cases} independent endpoint pairs checked");
}
