// Only public REVM and bitvec sources are linked in this test harness.
use revm_bytecode::{bitvec::vec::BitVec, Bytecode};

fn check(code: &[u8], zeros: usize, destinations: &[usize]) {
    let parsed = Bytecode::new_legacy(code.to_vec().into());
    assert_eq!(parsed.original_byte_slice(), code);
    assert_eq!(parsed.bytes_slice().len(), code.len() + zeros);
    assert!(parsed.bytes_slice()[code.len()..].iter().all(|&x| x == 0));
    let jumps = parsed.legacy_jump_table().unwrap();
    assert_eq!(jumps.len(), code.len());
    for i in 0..code.len() + 2 {
        assert_eq!(jumps.is_valid(i), destinations.contains(&i));
    }
}

#[test]
fn zero_and_stop() {
    check(&[], 1, &[]); // default constructor bypass
    check(&[0], 0, &[]);
    check(&[0x5b], 1, &[0]);
    check(&[0x5b, 0], 0, &[0]);
}

#[test]
fn immediate_tails() {
    for op in 0xe6..=0xe8 {
        check(&[op], 2, &[]);
        check(&[op, 0], 1, &[]);
        check(&[op, 0, 0], 0, &[]);
    }
    for op in [0xe5, 0xe9] {
        check(&[op], 1, &[]);
        check(&[op, 0], 0, &[]);
    }
}

#[test]
fn push_immediates_and_truncation() {
    for width in 1..=32 {
        let mut code = vec![0x5f + width as u8];
        for present in 0..=width {
            check(&code, width - present + 1, &[]);
            code.push(0x5b);
        }
        check(&code, 1, &[width + 1]);
        code.push(0);
        check(&code, 0, &[width + 1]);
    }
}

#[test]
fn jump_bits_across_byte_boundaries() {
    let mut code = [1; 25];
    for index in [0, 7, 8, 15, 23, 24] {
        code[index] = 0x5b;
    }
    check(&code, 1, &[0, 7, 8, 15, 23, 24]);
}

#[test]
fn reserved_and_unallocated_empty_vectors() {
    for bits in [0, 1, 7, 8, 9, 65, 32768] {
        let mut v = BitVec::<u8>::with_capacity(bits);
        assert!(v.is_empty());
        assert_eq!(v.capacity() == 0, bits == 0);
        if bits > 0 {
            v.resize(bits, true);
            v.clear();
            assert!(v.capacity() >= bits);
        }
        drop(v);
    }
}
