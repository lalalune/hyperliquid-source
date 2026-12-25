use node115_usd_class_transfer::{encode_body, ContainerMode, UsdClassTransferAction};

fn main() {
    for chain in 0..4 {
        for mode in [ContainerMode::Map, ContainerMode::Array] {
            let mut record = [0; 80];
            record[0] = 0xb9;
            record[24] = 2;
            record[32] = 0x12;
            record[33] = 0x03;
            record[64..72].copy_from_slice(&(127 + u64::from(chain)).to_le_bytes());
            record[72] = chain & 1;
            record[73] = chain;
            let action = UsdClassTransferAction::from_action_record(&record, b"42").unwrap();
            for byte in encode_body(&[], mode, action) {
                print!("{byte:02x}");
            }
            println!();
        }
    }
}
