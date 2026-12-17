use node115_borrow_lend_codec::{BorrowLendField, Operation};

#[test]
fn operations_round_trip_and_reject_out_of_range_tags() {
    for (idx, op) in Operation::ALL.iter().copied().enumerate() {
        assert_eq!(op.tag(), idx as u8);
        assert_eq!(Operation::from_tag(op.tag()), Some(op));
        assert_eq!(Operation::from_name(op.name()), Some(op));
        assert_eq!(op.tagged_result_word(), 0x09 | ((idx as u64) << 8));
    }
    for bad_tag in 4u8..=u8::MAX {
        assert_eq!(Operation::from_tag(bad_tag), None);
    }
}

#[test]
fn fields_round_trip_and_reject_near_miss_names() {
    for (idx, field) in BorrowLendField::ALL.iter().copied().enumerate() {
        assert_eq!(field.tag(), idx as u8);
        assert_eq!(BorrowLendField::from_name(field.name()), Some(field));
    }
    for bad in ["", "Borrow", "borrow ", "supply\0", "Operation", "token ", "amount2"] {
        assert_eq!(Operation::from_name(bad), None);
        assert_eq!(BorrowLendField::from_name(bad), None);
    }
}

#[test]
fn operation_msgpack_fixstr_preserves_existing_prefix() {
    let mut buf = vec![0x99, 0x88];
    Operation::Withdraw.append_msgpack_fixstr(&mut buf);
    assert_eq!(&buf[..2], &[0x99, 0x88]);
    assert_eq!(buf[2], 0xa8);
    assert_eq!(&buf[3..], b"withdraw");
}

#[test]
fn all_operations_emit_exact_fixstr_lengths() {
    for op in Operation::ALL {
        let mut buf = Vec::new();
        op.append_msgpack_fixstr(&mut buf);
        assert_eq!(buf[0], 0xa0 | (op.name().len() as u8));
        assert_eq!(&buf[1..], op.name().as_bytes());
    }
}
