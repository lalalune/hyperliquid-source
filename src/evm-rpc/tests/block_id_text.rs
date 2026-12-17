use evm_rpc::{parse_block_id_text, parse_number_text, BlockIdText, BlockIdTextError};

#[test]
fn padded_hash_is_distinct_from_the_same_numeric_height() {
    let padded = format!("0x{:064x}", 42);
    let number = parse_number_text(&padded).unwrap();
    assert_eq!(number.number, Some(42));
    let mut hash = [0; 32];
    hash[31] = 42;
    assert_eq!(parse_block_id_text(&padded), Ok(BlockIdText::Hash(hash)));
    assert_eq!(parse_block_id_text("0x2a"), Ok(BlockIdText::Number(number)));
    for spelling in [format!("0x{:063x}", 42), format!("0x{:065x}", 42)] {
        assert_eq!(
            parse_block_id_text(&spelling),
            Ok(BlockIdText::Number(number))
        );
    }
}

#[test]
fn fixed_hash_keeps_wire_byte_order() {
    for first in 0..=255u8 {
        let bytes: [u8; 32] = core::array::from_fn(|i| first.wrapping_add(i as u8));
        let upper = bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
        let lower = upper.to_ascii_lowercase();
        for digits in [upper, lower] {
            assert_eq!(
                parse_block_id_text(&format!("0x{digits}")),
                Ok(BlockIdText::Hash(bytes))
            );
        }
    }
}

#[test]
fn hash_width_is_checked_before_its_digits() {
    let digits = "a".repeat(64);
    for prefix in ["0X", "zz"] {
        assert_eq!(
            parse_block_id_text(&format!("{prefix}{digits}")),
            Err(BlockIdTextError::HashLength)
        );
    }
    assert_eq!(
        parse_block_id_text(&format!("0x{}g0", "0".repeat(62))),
        Err(BlockIdTextError::HashDigit)
    );
    for name in ["latest", "earliest", "pending", "finalized", "safe"] {
        assert_eq!(
            parse_block_id_text(name),
            parse_number_text(name)
                .map(BlockIdText::Number)
                .map_err(BlockIdTextError::Number)
        );
    }
}
