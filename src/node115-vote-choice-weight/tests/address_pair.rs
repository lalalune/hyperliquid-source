#[path = "../address_pair.rs"]
mod address_pair;
use address_pair::encode_address_pair;

#[test]
fn shortest_pair_retains_leading_zeroes_and_stops_after_weight() {
    let mut out = [0x55; 77];
    let address = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0xab, 0xcd, 0xef, 0xff,
    ];
    assert_eq!(
        encode_address_pair(&mut out, &address, 0, 1, 0),
        b"\x92\xd9\x2a0x000102030405060708090a0b0c0d0e0fabcdefff\x92\xa2no\x00"
    );
    assert_eq!(out[50..], [0x55; 27]);
}

#[test]
fn longest_pair_keeps_outer_array_and_fills_buffer() {
    let mut out = [0; 77];
    assert_eq!(
        encode_address_pair(&mut out, &[255; 20], 1, 2, u64::MAX),
        b"\x92\xd9\x2a0xffffffffffffffffffffffffffffffffffffffff\x82\xa6choice\xa7abstain\xa6weight\xcf\xff\xff\xff\xff\xff\xff\xff\xff"
    );
}
