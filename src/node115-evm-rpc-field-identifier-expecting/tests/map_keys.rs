#[path = "../keys.rs"]
mod keys;
use keys::{Field::*, Key, Schema::*};

#[test]
fn numeric_width_and_tag_are_independent() {
    let k = Key {
        tag: 1,
        byte: 2,
        word: 1 << 32,
        bytes: b"message",
    };
    assert_eq!(ErrorBody.identify(k), Data);
    assert_eq!(ErrorBody.identify(Key { tag: 4, ..k }), Ignore);
    assert_eq!(ErrorBody.identify(Key { tag: 2, ..k }), InvalidType);
    assert_eq!(Failure.identify(k), Ignore);
}

#[test]
fn byte_keys_are_exact() {
    for tag in 12..=15 {
        let k = Key {
            tag,
            byte: 0,
            word: 0,
            bytes: b"result",
        };
        assert_eq!(Success.identify(k), Result);
        assert_eq!(Failure.identify(k), Ignore);
        assert_eq!(
            Success.identify(Key {
                bytes: b"result\0",
                ..k
            }),
            Ignore
        );
    }
}
