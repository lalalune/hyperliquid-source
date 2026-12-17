use node115_borrow_lend_codec::{BorrowLendField, Operation};
use node115_borrow_lend_content_assembly::{assemble_map, assemble_sequence, Action, Stop, Value};

#[test]
fn map_assembly_is_order_independent_and_defaults_missing_amount() {
    let a = assemble_map(vec![
        ("token", Value::Token(42)),
        ("operation", Value::Operation(Operation::Supply)),
    ])
    .unwrap();
    assert_eq!(
        a,
        Action {
            operation: Operation::Supply,
            token: 42,
            amount: None,
        }
    );

    let b = assemble_map(vec![
        ("amount", Value::Amount(Some(Vec::new()))),
        ("operation", Value::Operation(Operation::Repay)),
        ("token", Value::Token(u64::MAX)),
    ])
    .unwrap();
    assert_eq!(b.amount, Some(Vec::new()));
    assert_eq!(b.token, u64::MAX);
}

#[test]
fn unknown_and_duplicate_keys_preempt_value_decoder_errors() {
    assert_eq!(
        assemble_map(vec![("unknown", Value::UnclosedValue)]),
        Err(Stop::UnknownField)
    );
    assert_eq!(
        assemble_map(vec![
            ("token", Value::Token(1)),
            ("token", Value::UnclosedValue),
        ]),
        Err(Stop::Duplicate(BorrowLendField::Token))
    );
    assert_eq!(
        assemble_map(vec![
            ("amount", Value::Amount(None)),
            ("amount", Value::UnclosedValue),
        ]),
        Err(Stop::Duplicate(BorrowLendField::Amount))
    );
}

#[test]
fn missing_field_precedence_checks_operation_before_token() {
    assert_eq!(
        assemble_map(vec![]),
        Err(Stop::Missing(BorrowLendField::Operation))
    );
    assert_eq!(
        assemble_map(vec![("operation", Value::Operation(Operation::Borrow))]),
        Err(Stop::Missing(BorrowLendField::Token))
    );
    assert_eq!(
        assemble_map(vec![("operation", Value::Token(7))]),
        Err(Stop::BeforeValueDecoder(BorrowLendField::Operation))
    );
}

#[test]
fn sequence_assembly_enforces_exact_arity_and_slot_types() {
    assert_eq!(assemble_sequence(vec![]), Err(Stop::InvalidSequenceLength(0)));
    assert_eq!(
        assemble_sequence(vec![Value::Operation(Operation::Withdraw)]),
        Err(Stop::InvalidSequenceLength(1))
    );
    assert_eq!(
        assemble_sequence(vec![
            Value::Operation(Operation::Withdraw),
            Value::Token(5),
        ]),
        Err(Stop::InvalidSequenceLength(2))
    );
    assert_eq!(
        assemble_sequence(vec![
            Value::Operation(Operation::Withdraw),
            Value::Token(5),
            Value::Amount(None),
            Value::UnclosedValue,
        ]),
        Err(Stop::InvalidSequenceLength(4))
    );
    assert_eq!(
        assemble_sequence(vec![
            Value::Operation(Operation::Withdraw),
            Value::UnclosedValue,
            Value::Amount(None),
        ]),
        Err(Stop::BeforeValueDecoder(BorrowLendField::Token))
    );
    assert_eq!(
        assemble_sequence(vec![
            Value::Operation(Operation::Withdraw),
            Value::Token(5),
            Value::Amount(Some(vec![1, 2, 3])),
        ]),
        Ok(Action {
            operation: Operation::Withdraw,
            token: 5,
            amount: Some(vec![1, 2, 3]),
        })
    );
}
