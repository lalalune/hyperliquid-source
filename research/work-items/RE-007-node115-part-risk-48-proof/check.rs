use l1_shared::nonce_set::EXPANDED_WINDOW_ADDRESSES;
use opaque::address_predicate;
use std::io::{self, Read};

fn main() {
    // Expected members come from the captured SIMD operands in compare.py.
    let mut keys = [[0u8; 20]; 8];
    for key in &mut keys {
        io::stdin().read_exact(key).unwrap();
    }
    for key in keys {
        assert!(!boundaries::address_predicate(&key));
        assert!(address_predicate(&key));
        for bit in 0..160 {
            let mut changed = key;
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(!address_predicate(&changed));
        }
    }
    for user in EXPANDED_WINDOW_ADDRESSES {
        assert_eq!(address_predicate(&user), keys.contains(&user));
    }
    println!("Rust: base 0/8, resolved 8/8 members accepted, 1280 one-bit neighbors and 11 other shared users rejected");
}
