use node115_bridge_request_mutation::{Key, Request, State, apply};

#[test]
fn diagnostic_follows_first_failure() {
    let mut state = State {
        requests: Default::default(),
        aggregate: 1,
    };
    let key = Key {
        address: [1; 20],
        word: u64::MAX,
    };
    let request = Request {
        recipient: [2; 20],
        amount: 2,
    };
    let balance = apply(&mut state, key.clone(), request.clone())
        .diagnostic()
        .unwrap();
    assert_eq!(balance.message, "bridge2 withdrawal balance bug");
    assert_eq!(balance.detail, None);
    assert_eq!(
        (balance.file, balance.line, balance.column),
        ("l1/src/bridge2.rs", 147, 68)
    );
    let snapshot = state.clone();
    let duplicate = apply(
        &mut state,
        key,
        Request {
            amount: u64::MAX,
            recipient: [3; 20],
        },
    )
    .diagnostic()
    .unwrap();
    assert_eq!(
        duplicate.message,
        "called `Result::unwrap()` on an `Err` value"
    );
    assert_eq!(
        duplicate.detail,
        Some("Signature tracker value already exists")
    );
    assert_eq!(
        (duplicate.file, duplicate.line, duplicate.column),
        ("l1/src/bridge2.rs", 145, 95)
    );
    assert_eq!(state, snapshot);
    let other = Key {
        address: [1; 20],
        word: 0,
    };
    assert_eq!(
        apply(
            &mut state,
            other,
            Request {
                amount: 1,
                ..request
            }
        )
        .diagnostic(),
        None
    );
    assert_eq!(state.aggregate, 0);
}
