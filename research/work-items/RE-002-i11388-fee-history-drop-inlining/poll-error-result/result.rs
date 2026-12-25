// MIT. RE-002 #11388. Successful formatting, opaque three-word string.
fn invalid_params(mut staged: [u8; 128], message: [u8; 24]) -> [u8; 128] {
    staged[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    staged[8..16].copy_from_slice(&2u64.to_le_bytes());
    staged[16..24].fill(0);
    staged[32..56].copy_from_slice(&message);
    staged[56..60].copy_from_slice(&5u32.to_le_bytes());
    staged[60..64].copy_from_slice(&(-32602i32).to_le_bytes());
    staged
}

fn main() {
    for seed in 0..=255u8 {
        let staged = std::array::from_fn(|i| seed ^ i as u8);
        let message = std::array::from_fn(|i| seed.wrapping_add(160 + i as u8));
        for byte in invalid_params(staged, message) {
            print!("{byte:02x}");
        }
        println!();
    }
}
