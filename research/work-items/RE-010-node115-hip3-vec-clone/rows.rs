#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The groups model copy widths, not the original Rust field types.
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Row {
    prefix: [u64; 2],
    words: (u32, u32, u32, u32),
    index: u32,
    block: ([u8; 16], u8),
    tail: (u8, u8),
}

#[no_mangle]
pub fn clone_rows(rows: &Vec<Row>) -> Vec<Row> {
    rows[..rows.len()].to_vec()
}

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};

    #[test]
    fn offsets() {
        assert_eq!(size_of::<Row>(), 56);
        assert_eq!(align_of::<Row>(), 8);
        assert_eq!(offset_of!(Row, words), 16);
        assert_eq!(offset_of!(Row, index), 32);
        assert_eq!(offset_of!(Row, block), 36);
        assert_eq!(offset_of!(Row, block.1), 52);
        assert_eq!(offset_of!(Row, tail), 53);
    }

    #[test]
    fn counts_and_storage() {
        for n in [0, 1, 2, 17, 256] {
            let mut input = Vec::with_capacity(n + 1);
            for k in 0..n {
                input.push(Row {
                    prefix: [k as u64, u64::MAX],
                    words: (0, 1, u32::MAX, k as u32),
                    index: !k as u32,
                    block: ([k as u8; 16], 255),
                    tail: (128, k as u8),
                });
            }
            let copy = clone_rows(&input);
            assert_eq!(copy, input);
            assert_eq!(copy.capacity(), n);
            if n == 0 {
                assert_eq!(copy.as_ptr() as usize, 8);
            } else {
                assert_ne!(copy.as_ptr(), input.as_ptr());
                input[0].block.1 = 0;
                assert_eq!(copy[0].block.1, 255);
            }
        }
    }
}
