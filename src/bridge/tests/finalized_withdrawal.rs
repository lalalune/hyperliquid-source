//! VoteEthFinalizedWithdrawal action body 0x2c02dd0: amount gate, result
//! forwarding, decision flag, perp DEX 0 unwrap and the LedgerDelta::Withdraw
//! update handed to the sink. Expected f64 bit patterns were computed
//! independently as float(x) / 1e6 in Python (IEEE binary64, round to even).
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use bridge::finalized_withdrawal::{
    vote_eth_finalized_withdrawal, DiscardLedger, ExchangeView, InvalidPerpDex, LedgerDelta,
    LedgerSink, AMOUNT_LIMIT, DELTA_IMAGE_LEN, INVALID_INPUT_NUMBER, INVALID_PERP_DEX,
    MISSING_PERP_DEX_PANIC, USD_SCALE, WITHDRAW_DELTA_TAG,
};
use bridge::raw_signature_tracker::{RawSignatureTracker, ValidatorKey, VoteAuthority};
use bridge::state::{lookup_fresh_withdrawal, WithdrawalEntryError, WithdrawalLookupError};
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

type Recorded = (Vec<[u8; 20]>, [u8; 12], [u8; 32], LedgerDelta);

#[derive(Default)]
struct Recorder(Vec<Recorded>);

impl LedgerSink for Recorder {
    fn record(
        &mut self,
        users: Vec<[u8; 20]>,
        time: &[u8; 12],
        hash: &[u8; 32],
        delta: LedgerDelta,
    ) {
        self.0.push((users, *time, *hash, delta));
    }
}

const TIME: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const VALUE: [u8; 32] = [0xa1; 32];
const USER: [u8; 20] = [0x42; 20];
const DESTINATION: [u8; 20] = [0x24; 20];

/// Native input layout: value, nonce (+0x20), usd (+0x28), user (+0x30),
/// destination (+0x44).
fn input(nonce: u64, usd: u64) -> [u8; 88] {
    let mut input = [0u8; 88];
    input[..32].copy_from_slice(&VALUE);
    input[32..40].copy_from_slice(&nonce.to_le_bytes());
    input[40..48].copy_from_slice(&usd.to_le_bytes());
    input[48..68].copy_from_slice(&USER);
    input[68..88].copy_from_slice(&DESTINATION);
    input
}

/// A 0x44d7b10 result image with filler outside the lanes 0x2c02dd0 reads.
fn image(word: u16, flag: u8, hash: [u8; 32]) -> [u8; 112] {
    let mut image = [0xee; 112];
    image[..2].copy_from_slice(&word.to_le_bytes());
    image[2] = flag;
    image[3..35].copy_from_slice(&hash);
    image
}

fn view(fees: &[u64]) -> ExchangeView<'_> {
    ExchangeView {
        perp_dex_withdraw_fees: fees,
        time: TIME,
    }
}

fn bits(delta: &LedgerDelta) -> (u64, u64, u64) {
    let LedgerDelta::Withdraw { usdc, nonce, fee } = *delta;
    (usdc.to_bits(), nonce, fee.to_bits())
}

#[test]
fn decision_records_one_withdraw_delta_from_native_lanes() {
    let hash = [0x5c; 32]; // differs from the input value: the hash is image bytes 3..35
    let fees = [1_000_000, 7_000_000];
    let mut sink = Recorder::default();
    let seen = Cell::new(None);
    let result = vote_eth_finalized_withdrawal(
        &input(0x0102_0304, 25_000_000),
        &view(&fees),
        |time| {
            seen.set(Some(*time));
            image(0x1a2, 1, hash)
        },
        &mut sink,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(
        seen.get(),
        Some(TIME),
        "R9 of the state step is the Exchange +0x60 time"
    );
    assert_eq!(sink.0.len(), 1);
    let (users, time, recorded_hash, delta) = &sink.0[0];
    assert_eq!(users, &vec![USER], "one 20-byte user from input +0x30");
    assert_eq!(*time, TIME);
    assert_eq!(*recorded_hash, hash);
    // 25.0 and 1.0: only perp DEX 0's bridge2_withdraw_fee is read.
    assert_eq!(
        bits(delta),
        (0x4039_0000_0000_0000, 0x0102_0304, 0x3ff0_0000_0000_0000)
    );

    let prefix = delta.image_prefix();
    assert_eq!(prefix[..8], WITHDRAW_DELTA_TAG.to_le_bytes());
    assert_eq!(prefix[8..16], 0x4039_0000_0000_0000u64.to_le_bytes());
    assert_eq!(prefix[16..24], 0x0102_0304u64.to_le_bytes());
    assert_eq!(prefix[24..], 0x3ff0_0000_0000_0000u64.to_le_bytes());
    assert_eq!((WITHDRAW_DELTA_TAG, DELTA_IMAGE_LEN), (1 << 63, 176));

    // The #115 sink 0x3fbb2a0 discards the same call.
    let result = vote_eth_finalized_withdrawal(
        &input(0x0102_0304, 25_000_000),
        &view(&fees),
        |_| image(0x1a2, 1, hash),
        &mut DiscardLedger,
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn amount_gate_precedes_the_state_step() {
    for usd in [AMOUNT_LIMIT, AMOUNT_LIMIT + 1, u64::MAX] {
        let mut sink = Recorder::default();
        let result = vote_eth_finalized_withdrawal(
            &input(1, usd),
            &view(&[1]),
            |_| panic!("0x44d7b10 is not reached for {usd:#x}"),
            &mut sink,
        );
        assert_eq!(result, Err(WithdrawalEntryError::AmountOutOfRange(usd)));
        let word = WithdrawalLookupError::Entry(result.unwrap_err()).result_word();
        assert_eq!(word, INVALID_INPUT_NUMBER);
        assert!(sink.0.is_empty());
    }
    let called = Cell::new(false);
    let result = vote_eth_finalized_withdrawal(
        &input(1, AMOUNT_LIMIT - 1),
        &view(&[]),
        |_| {
            called.set(true);
            image(0x1a2, 0, VALUE)
        },
        &mut Recorder::default(),
    );
    assert_eq!(result, Ok(()));
    assert!(called.get());
}

#[test]
fn errors_are_forwarded_whole_before_the_decision_flag() {
    for word in [
        0x94u16,
        0x9b,
        INVALID_PERP_DEX,
        0x1a1,
        0x1a3,
        0x01a2 ^ 0x0100,
    ] {
        let mut forwarded = image(word, 1, [0x77; 32]);
        for (i, byte) in forwarded.iter_mut().enumerate().skip(35) {
            *byte = i as u8;
        }
        let mut sink = Recorder::default();
        // No perp DEX: the error path never reaches the unwrap.
        let result =
            vote_eth_finalized_withdrawal(&input(9, 10), &view(&[]), |_| forwarded, &mut sink);
        assert_eq!(result, Err(WithdrawalEntryError::Forwarded(forwarded)));
        assert!(sink.0.is_empty());
    }
}

#[test]
fn only_flag_value_one_is_a_decision() {
    for flag in [0u8, 2, 0x81, 0xff] {
        let mut sink = Recorder::default();
        let result = vote_eth_finalized_withdrawal(
            &input(9, 10),
            &view(&[]),
            |_| image(0x1a2, flag, VALUE),
            &mut sink,
        );
        assert_eq!(
            result,
            Ok(()),
            "flag {flag:#x}: success without a perp DEX read"
        );
        assert!(sink.0.is_empty());
    }
    let mut sink = Recorder::default();
    let result = vote_eth_finalized_withdrawal(
        &input(9, 10),
        &view(&[3]),
        |_| image(0x1a2, 1, VALUE),
        &mut sink,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(sink.0.len(), 1);
}

#[test]
#[should_panic(expected = "called `Result::unwrap()` on an `Err` value: Invalid perp DEX")]
fn missing_perp_dex_panics_on_a_decision() {
    let _ = vote_eth_finalized_withdrawal(
        &input(9, 10),
        &view(&[]),
        |_| image(0x1a2, 1, VALUE),
        &mut Recorder::default(),
    );
}

#[test]
fn panic_text_uses_the_display_form() {
    let text = format!(
        "called `Result::unwrap()` on an `Err` value: {:?}",
        InvalidPerpDex
    );
    assert_eq!(text, MISSING_PERP_DEX_PANIC);
    assert_eq!(InvalidPerpDex.to_string(), "Invalid perp DEX");
    assert_eq!(INVALID_PERP_DEX, 0x156);
}

#[test]
fn conversions_match_independent_f64_expectations() {
    // (usd, fee, usdc bits, fee bits). 5/1e6 differs from 5*1e-6 in the last
    // bit; fees at and above 2^63 need the unsigned conversion; 2^53+3 rounds
    // to even.
    let cases: [(u64, u64, u64, u64); 5] = [
        (5, 5, 0x3ed4_f8b5_88e3_68f1, 0x3ed4_f8b5_88e3_68f1),
        (
            AMOUNT_LIMIT - 1,
            u64::MAX,
            0x426a_d7f2_9abc_af49,
            0x42b0_c6f7_a0b5_ed8d,
        ),
        (0, (1 << 63) + 1, 0, 0x42a0_c6f7_a0b5_ed8d),
        (
            1_000_000,
            (1 << 53) + 3,
            0x3ff0_0000_0000_0000,
            0x4200_c6f7_a0b5_ed8f,
        ),
        (25_000_000, 0, 0x4039_0000_0000_0000, 0),
    ];
    for (usd, fee, usdc_bits, fee_bits) in cases {
        let mut sink = Recorder::default();
        let fees = [fee];
        vote_eth_finalized_withdrawal(
            &input(77, usd),
            &view(&fees),
            |_| image(0x1a2, 1, VALUE),
            &mut sink,
        )
        .unwrap();
        assert_eq!(
            bits(&sink.0[0].3),
            (usdc_bits, 77, fee_bits),
            "usd {usd:#x} fee {fee:#x}"
        );
    }
    assert_eq!(USD_SCALE.to_bits(), 0x412e_8480_0000_0000);
}

struct Staking<'a>(&'a SnapshotStore);

impl VoteAuthority for Staking<'_> {
    fn active_member(&self, voter: &ValidatorKey) -> Option<bool> {
        let snapshot = self.0.snapshot_for_epoch(self.0.active_epoch).ok()?;
        Some(snapshot.signer_for_key(voter).is_some())
    }

    fn has_quorum(&self, voters: &BTreeSet<ValidatorKey>) -> bool {
        self.0
            .active_epoch_has_quorum(voters.iter().copied())
            .unwrap_or(false)
    }
}

fn vkey(n: u8) -> ValidatorKey {
    let mut key = [0x5a; 32];
    key[31] = n;
    key
}

#[test]
fn composed_with_the_vote_model_only_the_deciding_vote_records() {
    let mut staking = SnapshotStore::new(7);
    staking.insert_snapshot(EpochSnapshot {
        epoch: 7,
        entries: (1..=4u8)
            .map(|i| ValidatorEntry {
                key: vkey(i),
                signer: [i; 20],
                hot_address: [i + 0x80; 20],
                stake: 1,
            })
            .collect(),
    });
    let authority = Staking(&staking);
    let key = BridgeRequestKey {
        address: USER,
        word: 0x0102_0304,
    };
    let amount = 25_000_000u64;
    let mut requests = WithdrawalMutationState {
        requests: Default::default(),
        aggregate: u64::MAX,
    };
    apply_bridge_request_mutation(
        &mut requests,
        key.clone(),
        WithdrawalMutationRequest {
            amount,
            recipient: DESTINATION,
        },
    );
    let input = input(key.word, amount);
    let fees = [1_000_000];
    let exchange = view(&fees);
    let mut tracker = RawSignatureTracker::default();
    let mut sink = Recorder::default();
    let requests = RefCell::new(requests);
    for n in 1..=4u8 {
        let result = vote_eth_finalized_withdrawal(
            &input,
            &exchange,
            |_| {
                let mut out = [0x55; 112];
                let lookup = || {
                    let mut image = [0xee; 112];
                    image[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
                    image[2..34].copy_from_slice(&vkey(n));
                    image
                };
                let handoff = lookup_fresh_withdrawal(&requests.borrow(), &input, lookup);
                match handoff {
                    Ok(handoff) => {
                        handoff.vote_and_finish(
                            &mut tracker,
                            &authority,
                            |k| {
                                requests.borrow_mut().requests.remove(k);
                            },
                            |_| {},
                            &mut out,
                        );
                    }
                    // 0x44d7d90 writes only the word.
                    Err(e) => out[..2].copy_from_slice(&e.result_word().to_le_bytes()),
                }
                out
            },
            &mut sink,
        );
        match n {
            1 | 2 => assert_eq!((result, sink.0.len()), (Ok(()), 0), "vote {n}"),
            3 => assert_eq!((result, sink.0.len()), (Ok(()), 1), "vote {n} decides"),
            _ => {
                let Err(WithdrawalEntryError::Forwarded(out)) = result else {
                    panic!("late vote must forward the 0x94 image");
                };
                assert_eq!(out[..2], 0x94u16.to_le_bytes());
                assert_eq!(out[2..], [0x55; 110]);
                assert_eq!(sink.0.len(), 1);
            }
        }
    }
    let (users, time, hash, delta) = &sink.0[0];
    assert_eq!((users.as_slice(), *time, *hash), (&[USER][..], TIME, VALUE));
    assert_eq!(
        bits(delta),
        (0x4039_0000_0000_0000, key.word, 0x3ff0_0000_0000_0000)
    );
    assert!(requests.borrow().requests.is_empty());
}
