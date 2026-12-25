//! RE-009 #3910. One allocator and one table for the four prefix/key forms.
//! Keeps the existing prefix-key probe's independent MIT design.
//! The receiver's first field is sufficient here. Its trailing fields are not inferred.
#![forbid(unsafe_code)]

use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Table {
    prefix: Vec<u8>,
}

impl Table {
    #[inline(never)]
    fn prefix_key(&self) -> Vec<u8> {
        [self.prefix.clone(), Vec::new()].concat()
    }

    #[inline(never)]
    fn key_32(&self, key: &[u8; 32]) -> Vec<u8> {
        [self.prefix.clone(), key.to_vec()].concat()
    }

    #[inline(never)]
    fn full_key(&self, key: &[u8; 32]) -> Vec<u8> {
        [self.key_32(key), Vec::new()].concat()
    }

    #[inline(never)]
    fn key_height(&self, height: u64) -> Vec<u8> {
        [self.prefix_key(), height.to_be_bytes().to_vec()].concat()
    }
}

// A variable-length use keeps the shared concat from specializing to two items.
#[inline(never)]
fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn main() {
    let t = black_box(Table {
        prefix: b"En".to_vec(),
    });
    let key = black_box(std::array::from_fn(|i| i as u8));
    let n = black_box(0x0102_0304_0506_0708);
    let p: fn(&Table) -> Vec<u8> = black_box(Table::prefix_key);
    let k: fn(&Table, &[u8; 32]) -> Vec<u8> = black_box(Table::key_32);
    let f: fn(&Table, &[u8; 32]) -> Vec<u8> = black_box(Table::full_key);
    let h: fn(&Table, u64) -> Vec<u8> = black_box(Table::key_height);
    let j: fn(&[Vec<u8>]) -> Vec<u8> = black_box(join);
    assert_eq!(p(&t), b"En");
    let mut expected = b"En".to_vec();
    expected.extend_from_slice(&key);
    assert_eq!(k(&t, &key), expected);
    assert_eq!(f(&t, &key), expected);
    let empty = black_box(Table { prefix: Vec::new() });
    assert!(p(&empty).is_empty());
    assert_eq!(k(&empty, &key), key);
    assert_eq!(h(&empty, 0), [0; 8]);
    assert_eq!(h(&empty, u64::MAX), [255; 8]);
    assert_eq!(h(&t, n), b"En\x01\x02\x03\x04\x05\x06\x07\x08");
    assert_eq!(j(&[vec![1], vec![], vec![2]]), [1, 2]);
}
