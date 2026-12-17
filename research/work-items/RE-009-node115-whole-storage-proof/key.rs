#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct A;
    #[global_allocator]
    static ALLOC: A = A;
    extern "C" {
        fn _rjem_malloc(n: usize) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, n: usize, f: i32);
        fn _rjem_mallocx(n: usize, f: i32) -> *mut u8;
    }
    unsafe impl GlobalAlloc for A {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if l.align() <= 8 {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 8 {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
}
#[no_mangle]
#[inline(never)]
pub fn short_key(p: &Vec<u8>, k: [u8; 20]) -> Vec<u8> {
    [p.as_slice().to_vec(), k.to_vec()].concat()
}
#[no_mangle]
#[inline(never)]
pub fn long_key(p: &Vec<u8>, k: ([u64; 4], [u8; 20])) -> Vec<u8> {
    let prefix = p.as_slice().to_vec();
    let mut key = [0; 52];
    key[..20].copy_from_slice(&k.1);
    for (chunk, word) in key[20..].chunks_exact_mut(8).zip(k.0.iter().rev()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    [prefix, key.to_vec()].concat()
}
#[no_mangle]
pub fn many(p: &[Vec<u8>]) -> Vec<u8> {
    p.concat()
}
fn main() {}

#[test]
fn wire_order() {
    let a = std::array::from_fn(|i| i as u8);
    for p in [vec![], b"Es".to_vec(), vec![255; 31]] {
        assert_eq!(short_key(&p, a), [p.as_slice(), &a].concat());
        let limbs = [
            0x18191a1b1c1d1e1f,
            0x1011121314151617,
            0x08090a0b0c0d0e0f,
            0x0001020304050607,
        ];
        let mut expected = p.clone();
        expected.extend(a);
        expected.extend(0..32);
        assert_eq!(long_key(&p, (limbs, a)), expected);
    }
}

#[test]
fn frozen_keys() {
    use std::convert::TryInto;
    fn bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    let rows = include_str!("../RE-011-storage-read-115/key-vectors.tsv");
    assert_eq!(rows.lines().skip(1).count(), 258);
    for line in rows.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let address = bytes(fields[1]).try_into().unwrap();
        let limbs: Vec<_> = fields[2]
            .split(',')
            .map(|s| u64::from_str_radix(s, 16).unwrap())
            .collect();
        let input = (limbs.try_into().unwrap(), address);
        assert_eq!(long_key(&vec![], input), bytes(fields[3]), "{}", fields[0]);
        assert_eq!(
            long_key(&b"Es".to_vec(), input),
            bytes(fields[4]),
            "{}",
            fields[0]
        );
    }
}
