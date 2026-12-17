use alloy_eips::BlockId;
use evm_rpc::{BlockIdText, parse_block_id_text, parse_number_text};

fn main() {
    let mut cases = 0;
    for first in 0..=255u8 {
        let bytes: [u8; 32] = core::array::from_fn(|i| first.wrapping_add(i as u8));
        let upper = bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
        for digits in [upper.clone(), upper.to_ascii_lowercase()] {
            let text = format!("0x{digits}");
            let json = serde_json::Value::String(text.clone());
            let Ok(BlockId::Hash(reference)) = serde_json::from_value::<BlockId>(json) else {
                panic!("expected reference hash")
            };
            assert_eq!(reference.block_hash.as_slice(), bytes);
            assert_eq!(parse_block_id_text(&text), Ok(BlockIdText::Hash(bytes)));
            cases += 1;
        }
    }
    let padded = format!("0x{:064x}", 42);
    println!(
        "padded 42: number API {:?}, storage visitor {:?}, Alloy hash",
        parse_number_text(&padded),
        parse_block_id_text(&padded)
    );
    println!("{cases} fixed-width hash spellings agree on hash contents with Alloy 1.8.3");
}
