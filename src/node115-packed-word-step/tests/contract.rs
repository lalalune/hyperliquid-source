//! Target-grounded boundary and adversarial tests for node #115's packed-word
//! permit CAS step (RE-014-packed-word-step-rust-115).

use core::sync::atomic::{AtomicU64, Ordering};
use node115_packed_word_step::{
    WordStep, node115_permit_init_probe, node115_permit_step_probe, prepare_capacity,
    try_decrement,
};

#[test]
fn prepare_capacity_enforces_exact_61_bit_limit() {
    assert_eq!(prepare_capacity(0), Some(0));
    assert_eq!(prepare_capacity(1), Some(2));
    let max_valid = (1u64 << 61) - 1;
    assert_eq!(prepare_capacity(max_valid), Some(max_valid * 2));

    // Exact boundary 1 << 61 and higher values are rejected
    assert_eq!(prepare_capacity(1u64 << 61), None);
    assert_eq!(prepare_capacity(u64::MAX), None);
}

#[test]
fn try_decrement_gates_and_cas_transitions() {
    // Bit 0 set -> FlagGate takes precedence over EmptyGate and Decremented
    for initial in [1u64, 3, 5, u64::MAX] {
        let word = AtomicU64::new(initial);
        assert_eq!(try_decrement(&word), WordStep::FlagGate);
        assert_eq!(word.load(Ordering::SeqCst), initial);
    }

    // Even value < 2 (i.e. 0) -> EmptyGate
    let zero = AtomicU64::new(0);
    assert_eq!(try_decrement(&zero), WordStep::EmptyGate);
    assert_eq!(zero.load(Ordering::SeqCst), 0);

    // Even value >= 2 decrements by 2 until 0
    let word = AtomicU64::new(prepare_capacity(3).unwrap());
    assert_eq!(word.load(Ordering::SeqCst), 6);
    assert_eq!(try_decrement(&word), WordStep::Decremented);
    assert_eq!(word.load(Ordering::SeqCst), 4);
    assert_eq!(try_decrement(&word), WordStep::Decremented);
    assert_eq!(word.load(Ordering::SeqCst), 2);
    assert_eq!(try_decrement(&word), WordStep::Decremented);
    assert_eq!(word.load(Ordering::SeqCst), 0);
    assert_eq!(try_decrement(&word), WordStep::EmptyGate);
}

#[test]
fn extern_c_probes_match_rust_api_contract() {
    let mut out = [0xDEAD_BEEFu64; 2];
    unsafe {
        node115_permit_init_probe(out.as_mut_ptr(), 42);
    }
    assert_eq!(out, [1, 84]);

    // Refused capacity writes 0 to out[0] and leaves out[1] untouched
    out = [0xAAAA, 0xBBBB];
    unsafe {
        node115_permit_init_probe(out.as_mut_ptr(), 1u64 << 61);
    }
    assert_eq!(out, [0, 0xBBBB]);

    // Step probe reports (route, post-step word)
    let word = AtomicU64::new(4);
    unsafe {
        node115_permit_step_probe(out.as_mut_ptr(), &word);
    }
    assert_eq!(out, [WordStep::Decremented as u64, 2]);

    let flagged = AtomicU64::new(7);
    unsafe {
        node115_permit_step_probe(out.as_mut_ptr(), &flagged);
    }
    assert_eq!(out, [WordStep::FlagGate as u64, 7]);
}
