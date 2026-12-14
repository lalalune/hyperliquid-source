//! RE-010, node #115. Front ends 0x2c766e0 / 0x560dbb0 / 0x560dca0.
use exchange::{
    l1_shared::nonce_set::NonceReject,
    orchestrator::{Exchange, NonceCounters},
};

#[test]
fn lookup_precedes_rejection_and_only_success_advances_both_counters() {
    let mut ex = Exchange::new();
    let key = [0x42; 20];
    let now = 1_700_000_000_000;
    ex.begin_block(3, now);
    let upper = now + 86_400_000;
    let lower = now - 172_800_000;
    assert_eq!(
        ex.admit_nonce(&key, upper + 1),
        Err(NonceReject::AboveUpperBound {
            nonce: upper + 1,
            upper
        })
    );
    assert!(ex.nonces[&key].is_empty());
    assert_eq!(
        ex.nonce_counters,
        NonceCounters {
            attempts: 1,
            successes: 0
        }
    );
    assert_eq!(ex.admit_nonce(&key, upper), Ok(0));
    assert_eq!(ex.admit_nonce(&key, lower), Ok(0));
    assert_eq!(
        ex.admit_nonce(&key, lower),
        Err(NonceReject::Duplicate { nonce: lower })
    );
    assert_eq!(
        ex.admit_nonce(&key, lower - 1),
        Err(NonceReject::BelowLowerBound {
            nonce: lower - 1,
            lower
        })
    );
    assert_eq!(
        ex.nonce_counters,
        NonceCounters {
            attempts: 5,
            successes: 2
        }
    );
    assert!(ex.nonces[&key].iter().eq([lower, upper]));
    ex.begin_block(4, now + 1);
    assert_eq!(ex.admit_nonce(&key, upper + 1), Ok(2));
    assert_eq!(
        ex.nonce_counters,
        NonceCounters {
            attempts: 6,
            successes: 3
        }
    );
}

#[test]
fn two_addresses_select_window_and_ring_independently() {
    // +3 and +0x2b of the success input to 0x22ec9b0.
    let key = [0x42; 20];
    let mut ex = Exchange::new();
    // Exercise the two set tests and all three inline comparisons of 0x4228310.
    let rows = include_str!(
        "../../../research/work-items/action-wire-nonce-admission-115/special-addresses.tsv"
    );
    assert_eq!(rows.lines().skip(1).count(), 19);
    for line in rows.lines().skip(1) {
        let (_, hex) = line.split_once("\t0x").unwrap();
        assert_eq!(hex.len(), 40);
        let expanded =
            std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        ex.nonces.clear();
        for nonce in 0..401 {
            ex.admit_nonce_for(&expanded, &key, nonce).unwrap();
        }
        assert_eq!(ex.nonces.len(), 1);
        assert!(ex.nonces[&key].iter().eq(1..401));
        // A shorter window uses len - 100 as its floor BEFORE the duplicate check.
        assert_eq!(
            ex.admit_nonce(&key, 300),
            Err(NonceReject::BelowRingFloor {
                nonce: 300,
                floor: 301
            })
        );
        assert_eq!(
            ex.admit_nonce(&key, 301),
            Err(NonceReject::Duplicate { nonce: 301 })
        );
        assert!(ex.nonces[&key].iter().eq(1..401));
        ex.admit_nonce(&key, 401).unwrap();
        assert!(ex.nonces[&key].iter().eq(302..402));
    }
    assert_eq!(
        ex.nonce_counters,
        NonceCounters {
            attempts: 19 * 404,
            successes: 19 * 402
        }
    );
}

#[test]
fn counters_saturate_independently_at_both_inc_cmove_pairs() {
    let mut ex = Exchange::new();
    ex.nonce_counters = NonceCounters {
        attempts: u64::MAX - 1,
        successes: u64::MAX - 2,
    };
    let key = [0; 20];
    ex.admit_nonce(&key, 1).unwrap();
    assert_eq!(ex.admit_nonce(&key, 1).unwrap_err().tag(), 0xcd);
    assert_eq!(
        ex.nonce_counters,
        NonceCounters {
            attempts: u64::MAX,
            successes: u64::MAX - 1
        }
    );
    ex.admit_nonce(&key, 2).unwrap();
    ex.admit_nonce(&key, 3).unwrap();
    assert_eq!(
        ex.nonce_counters,
        NonceCounters {
            attempts: u64::MAX,
            successes: u64::MAX
        }
    );
}
