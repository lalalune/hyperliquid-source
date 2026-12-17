use node115_token_id::{token_id, RegisterError, TokenIds, TokenSpec, MAX_INDEX};
use node115_token_name_gate::{register_with_names, NameGateError, TokenNameRecord};

#[test]
fn duplicate_name_precedes_id_and_does_not_mutate_membership() {
    let spec = TokenSpec {
        name: "AAA",
        sz_decimals: 5,
        wei_decimals: 10,
    };
    let rows = ["USDC", "PURR", "AAA"].map(TokenNameRecord::new);
    let mut ids = TokenIds::new();
    assert_eq!(
        register_with_names(&mut ids, &spec, &rows, 0),
        Err(NameGateError::DuplicateName)
    );
    assert!(ids.is_empty());
    assert_eq!(
        NameGateError::DuplicateName.message(),
        "duplicate token names not currently allowed"
    );
    let id = token_id(&spec, 3).unwrap();
    assert_eq!(register_with_names(&mut ids, &spec, &rows, 1), Ok(id));
    assert_eq!(
        register_with_names(&mut ids, &spec, &rows, 0),
        Err(NameGateError::DuplicateName)
    );
    assert_eq!(
        register_with_names(&mut ids, &spec, &rows, 255),
        Err(NameGateError::Registry(RegisterError::TokenIdAlreadyExists))
    );
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&id));
}

#[test]
fn last_record_matters_even_above_limit() {
    let spec = TokenSpec {
        name: "END",
        sz_decimals: 0,
        wei_decimals: 5,
    };
    let mut rows: Vec<_> = (0..MAX_INDEX)
        .map(|_| TokenNameRecord::new("ENd"))
        .collect();
    let mut ids = TokenIds::new();
    assert_eq!(
        register_with_names(&mut ids, &spec, &rows, 0),
        token_id(&spec, MAX_INDEX)
            .map_err(RegisterError::Encode)
            .map_err(NameGateError::Registry)
    );
    rows.push(TokenNameRecord::new("END"));
    assert_eq!(
        register_with_names(&mut ids, &spec, &rows, 0),
        Err(NameGateError::DuplicateName)
    );
    assert_eq!(
        register_with_names(&mut ids, &spec, &rows, 2),
        Err(NameGateError::Registry(RegisterError::TooManyTokens))
    );
    assert_eq!(ids.len(), 1);
}
