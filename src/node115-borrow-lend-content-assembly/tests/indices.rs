use node115_borrow_lend_codec::{BorrowLendField, Operation};
use node115_borrow_lend_content_assembly::{Action, MapKey::*, Stop, Value, assemble_content_map};

#[test]
fn mixed_keys_share_presence_and_duplicate_guards() {
    let entries = [
        (U64(2), Value::Amount(None)),
        (U8(0), Value::Operation(Operation::Supply)),
        (Name("token"), Value::Token(17)),
    ];
    assert_eq!(
        assemble_content_map(entries.clone()),
        Ok(Action {
            operation: Operation::Supply,
            token: 17,
            amount: None,
        })
    );
    for (key, field) in [
        (Name("operation"), BorrowLendField::Operation),
        (U64(1), BorrowLendField::Token),
        (U8(2), BorrowLendField::Amount),
    ] {
        assert_eq!(
            assemble_content_map(
                entries
                    .clone()
                    .into_iter()
                    .chain([(key, Value::UnclosedValue)])
            ),
            Err(Stop::Duplicate(field))
        );
    }
}

#[test]
fn bad_keys_preempt_value_and_missing_field_checks() {
    for key in [U16(1), U32(2)] {
        assert_eq!(
            assemble_content_map([(key, Value::UnclosedValue)]),
            Err(Stop::InvalidFieldType)
        );
    }
    for index in [3, 256, 1 << 32, u64::MAX] {
        assert_eq!(
            assemble_content_map([(U64(index), Value::UnclosedValue)]),
            Err(Stop::InvalidFieldIndex(index))
        );
    }
}
