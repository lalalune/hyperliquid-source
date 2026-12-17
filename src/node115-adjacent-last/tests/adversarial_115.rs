#![forbid(unsafe_code)]

use node115_adjacent_last::{compact, Record};

fn mk(key_byte: u8, tail_byte: u8) -> Record {
    let mut r = [0u8; 32];
    r[..20].fill(key_byte);
    r[20..].fill(tail_byte);
    r
}

#[test]
fn empty_and_singleton_slices_are_unchanged() {
    let mut empty: [Record; 0] = [];
    assert_eq!(compact(&mut empty), 0);

    let mut single = [mk(0xaa, 0x01)];
    assert_eq!(compact(&mut single), 1);
    assert_eq!(single[0], mk(0xaa, 0x01));
}

#[test]
fn nonadjacent_duplicate_keys_stay_separate_and_last_of_each_run_wins() {
    let mut rows = [
        mk(1, 10),
        mk(1, 11),
        mk(1, 12),
        mk(2, 20),
        mk(1, 30),
        mk(1, 31),
    ];
    let n = compact(&mut rows);
    assert_eq!(n, 3);
    assert_eq!(rows[0], mk(1, 12));
    assert_eq!(rows[1], mk(2, 20));
    assert_eq!(rows[2], mk(1, 31));
}

#[test]
fn boundary_byte_19_is_key_while_byte_20_is_payload() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a[19] = 1;
    b[19] = 2;
    let mut distinct = [a, b];
    assert_eq!(compact(&mut distinct), 2);

    let mut c = [0u8; 32];
    let mut d = [0u8; 32];
    c[19] = 7;
    d[19] = 7;
    c[20] = 1;
    d[20] = 2;
    let mut same_key = [c, d];
    assert_eq!(compact(&mut same_key), 1);
    assert_eq!(same_key[0][20], 2);
}

#[test]
fn all_distinct_returns_original_len_without_mutation() {
    let mut rows = [mk(0, 1), mk(1, 2), mk(2, 3), mk(3, 4)];
    let snap = rows;
    assert_eq!(compact(&mut rows), 4);
    assert_eq!(rows, snap);
}
