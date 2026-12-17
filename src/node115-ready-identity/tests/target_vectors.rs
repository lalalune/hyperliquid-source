//! Target-grounded boundary and adversarial tests for node #115
//! `0x154cd10..0x154ce3b` ready-vector identity scan (`RE-001-ready-identity-rust-115`, `#3906`).

use node115_ready_identity::{Key, ready_contains};

#[test]
fn disabled_gate_short_circuits_and_counter_limit_refuses() {
    let key = Key {
        bytes: b"node115",
        word: 7,
        token: 99,
    };
    let rows = [Key {
        bytes: b"node115",
        word: 7,
        token: 99,
    }];
    // enabled != 1 returns Some(false) even when counter is at limit or rows match
    assert_eq!(ready_contains(0, u64::MAX, rows, &key), Some(false));
    assert_eq!(ready_contains(2, 0, [Key { bytes: b"node115", word: 7, token: 99 }], &key), Some(false));

    // enabled == 1 with counter >= (1 << 63) - 1 returns None
    let limit = (1u64 << 63) - 1;
    assert_eq!(
        ready_contains(1, limit, [Key { bytes: b"node115", word: 7, token: 99 }], &key),
        None
    );
    assert_eq!(
        ready_contains(1, limit - 1, [Key { bytes: b"node115", word: 7, token: 99 }], &key),
        Some(true)
    );
}

#[test]
fn requires_exact_token_word_length_and_byte_match() {
    let target = Key {
        bytes: b"validator-a",
        word: 42,
        token: 0x115,
    };
    let mismatches = [
        Key { bytes: b"validator-a", word: 42, token: 0x114 }, // token differs
        Key { bytes: b"validator-a", word: 43, token: 0x115 }, // word differs
        Key { bytes: b"validator-ab", word: 42, token: 0x115 }, // len differs
        Key { bytes: b"validator-b", word: 42, token: 0x115 }, // last byte differs
    ];
    assert_eq!(ready_contains(1, 0, mismatches, &target), Some(false));

    let with_hit = [
        Key { bytes: b"validator-b", word: 42, token: 0x115 },
        Key { bytes: b"validator-a", word: 42, token: 0x115 },
    ];
    assert_eq!(ready_contains(1, 10, with_hit, &target), Some(true));
}
