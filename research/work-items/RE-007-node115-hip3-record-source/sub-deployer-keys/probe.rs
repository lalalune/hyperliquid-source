use node115_hip3_disabled_record::encode_sub_deployer_key;
fn main() {
    for pad in [0, 0xff, 0x55] {
        for tag in 0..=255 {
            let mut row = [pad; 32];
            row[0] = tag;
            if let Some(key) = encode_sub_deployer_key(&row) {
                for byte in key.as_bytes() {
                    print!("{byte:02x}");
                }
            }
            println!();
        }
    }
}
