// Test driver only. No node code is linked.
#[path = "../../../src/node115-alt-trading-action-deserialize/u256/src/lib.rs"]
mod child;

fn main() {
    let bytes: Vec<u8> = (1..=32).collect();
    for n in 0..=32 {
        let value = child::U256::from(&bytes[..n]);
        for limb in value.0 {
            for byte in limb.to_le_bytes() {
                print!("{byte:02x}");
            }
        }
        println!();
    }
}
