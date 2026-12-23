// SPDX-License-Identifier: MIT
//! #115 exchangeStatus from synthetic named and positional MessagePack states.
//! Unrelated values are placeholders, never engine restore fixtures.
use hl_node::abci_state_file::apply_exchange_status;
use info_api::global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::read_state_file;
use std::net::Ipv4Addr;

const HEIGHT: u64 = 0x0102_0304_0506_0708;
const NOW: &str = "2024-02-29T12:34:56.123456789";
const UNTIL: &str = "2024-02-29T12:34:56.123456790";
const OLD: &str = "2023-01-01T00:00:00";
const ACTIVE: &str = r#"{"specialStatuses":["time=2024-02-29 12:34:56.123456789 before post_only_until_time=2024-02-29 12:34:56.123456790"],"time":1709210096123}"#;
const CLEAR: &str = r#"{"specialStatuses":null,"time":1709210096123}"#;

fn text(value: &str) -> Vec<u8> {
    assert!(value.len() < 32);
    let mut bytes = vec![0xa0 | value.len() as u8];
    bytes.extend_from_slice(value.as_bytes());
    bytes
}

fn context(sequence: bool, now: &[u8]) -> Vec<u8> {
    context_fields(sequence, now, (1 << 13) - 1)
}

fn context_fields(sequence: bool, now: &[u8], present: u16) -> Vec<u8> {
    let mut height = vec![0xcf];
    height.extend_from_slice(&HEIGHT.to_be_bytes());
    let mut ctx = vec![if sequence { 0x90 } else { 0x80 }];
    for (index, (key, value)) in [
        ("hardfork_height", vec![1]),
        ("hardfork", vec![0x92, 1, 2]),
        ("height", height),
        ("tx_index", vec![0xc0]),
        ("round", vec![42]),
        ("time", now.to_vec()),
        ("prev_time", text(OLD)),
        ("next_oid", vec![2]),
        ("next_lid", vec![3]),
        ("next_twap_id", vec![4]),
        ("system_nonce", vec![5]),
        ("use_system_nonce", vec![0xc2]),
        ("mac", vec![6]),
    ]
    .into_iter()
    .enumerate()
    {
        if present & (1 << index) == 0 {
            continue;
        }
        ctx[0] += 1;
        if !sequence {
            ctx.extend(text(key));
        }
        ctx.extend(value);
    }
    ctx
}

fn checkpoint(ctx: &[u8], deadline: &[u8]) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Locus { key: "ctx", .. } => out.extend_from_slice(ctx),
            CheckpointField::Locus { key: "chn", .. } => out.extend(text("Mainnet")),
            CheckpointField::Exchange { slot: 16, .. } => out.extend_from_slice(deadline),
            CheckpointField::Exchange { slot: 15 | 45, .. } => out.extend(text(OLD)),
            CheckpointField::Exchange { slot: 17, .. } => out.push(7),
            _ => out.push(0xc0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

fn reply(state: &InfoStateSnapshot) -> String {
    // Exercise the in-process handler. No socket is opened.
    let response = InfoApiServer::new(state.clone()).handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"exchangeStatus"}"#,
        0.0,
    );
    assert_eq!(response.status, 200);
    response.body
}

#[test]
fn named_exchange_with_map_or_sequence_context_keeps_the_last_nanosecond() {
    for sequence in [false, true] {
        let mut state = InfoStateSnapshot::new(ChainName::Mainnet, HEIGHT, 55);
        for (deadline, expected) in [(UNTIL, ACTIVE), (NOW, CLEAR), (OLD, CLEAR)] {
            let bytes = checkpoint(&context(sequence, &text(NOW)), &text(deadline));
            let clocks = read_state_file(&bytes)
                .unwrap()
                .exchange_status_clocks()
                .unwrap();
            assert_eq!(clocks.height, HEIGHT);
            assert_eq!(clocks.time.date_word, 0xfd03c6);
            assert_eq!(clocks.time.seconds, 45_296);
            assert_eq!(clocks.time.nanos, 123_456_789);
            apply_exchange_status(&bytes, &mut state).unwrap();
            assert_eq!(reply(&state), expected);
            assert_eq!(state.vault_now_ms, 55);
        }
    }
}

#[test]
fn chain_and_height_must_match_before_any_update() {
    let bytes = checkpoint(&context(false, &text(NOW)), &text(UNTIL));
    for (chain, height) in [
        (ChainName::Testnet, HEIGHT),
        (ChainName::Mainnet, HEIGHT - 1),
    ] {
        let mut state = InfoStateSnapshot::new(chain, height, 55);
        let before = reply(&state);
        assert!(apply_exchange_status(&bytes, &mut state).is_none());
        assert_eq!(reply(&state), before);
    }
}

#[test]
fn wrong_clock_types_malformed_dates_and_incomplete_documents_preserve_the_reply() {
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, HEIGHT, 55);
    let ctx = context(false, &text(NOW));
    let bytes = checkpoint(&ctx, &text(UNTIL));
    apply_exchange_status(&bytes, &mut state).unwrap();
    for bad in [text("2023-02-29T12:34:56"), vec![0xc0], vec![0xc4, 1, b'1']] {
        assert!(
            apply_exchange_status(&checkpoint(&context(false, &bad), &text(OLD)), &mut state)
                .is_none()
        );
        assert!(apply_exchange_status(&checkpoint(&ctx, &bad), &mut state).is_none());
        assert_eq!(reply(&state), ACTIVE);
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    for bad in [&bytes[..bytes.len() - 1], &trailing] {
        assert!(apply_exchange_status(bad, &mut state).is_none());
        assert_eq!(reply(&state), ACTIVE);
    }
}

#[test]
fn missing_duplicate_and_negative_context_inputs_are_rejected() {
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, HEIGHT, 55);
    let ctx = context(false, &text(NOW));
    let mut missing = ctx.clone();
    let key = text("time");
    let at = missing.windows(key.len()).position(|w| w == key).unwrap();
    missing[at + 1] = b'x';
    let mut duplicate = ctx.clone();
    duplicate[0] += 1;
    duplicate.extend(text("time"));
    duplicate.extend(text(OLD));
    let mut negative = ctx;
    let height = negative.iter().position(|b| *b == 0xcf).unwrap();
    negative.splice(height..height + 9, [0xff]);
    for bad in [missing, duplicate, negative, vec![0x90], vec![0xc0]] {
        let bytes = checkpoint(&bad, &text(UNTIL));
        assert!(read_state_file(&bytes).is_ok());
        assert!(apply_exchange_status(&bytes, &mut state).is_none());
    }
}

// The six missing-field exits of #115 Context reader 0x30d1c60.
// Check all subsets, including cases with the two status clocks but a
// missing mandatory Context field such as prev_time or next_lid.
#[test]
fn map_omissions_follow_the_context_completion_guards() {
    let required = [0, 2, 5, 6, 7, 8];
    let mut accepted = 0;
    for present in 0u16..(1 << 13) {
        let mut state = InfoStateSnapshot::new(ChainName::Mainnet, HEIGHT, 55);
        let ctx = context_fields(false, &text(NOW), present);
        let bytes = checkpoint(&ctx, &text(UNTIL));
        let expected = required.iter().all(|i| present & (1 << i) != 0);
        let applied = apply_exchange_status(&bytes, &mut state).is_some();
        assert_eq!(applied, expected, "Context map {present:#x}");
        if applied {
            accepted += 1;
            assert_eq!(reply(&state), ACTIVE);
        }
    }
    assert_eq!(accepted, 128);
}

#[test]
fn sequence_may_end_after_next_lid_without_losing_the_deadline() {
    for count in 0..=13 {
        let ctx = context_fields(true, &text(NOW), (1 << count) - 1);
        let mut state = InfoStateSnapshot::new(ChainName::Mainnet, HEIGHT, 55);
        let before = reply(&state);
        let bytes = checkpoint(&ctx, &text(UNTIL));
        let applied = apply_exchange_status(&bytes, &mut state).is_some();
        assert_eq!(applied, count >= 9, "Context array length {count}");
        if applied {
            assert_eq!(reply(&state), ACTIVE);
            apply_exchange_status(&checkpoint(&ctx, &text(NOW)), &mut state).unwrap();
            assert_eq!(reply(&state), CLEAR);
        } else {
            assert_eq!(reply(&state), before);
        }
    }
}

// Use the same field values for all four combinations of Exchange and
// Locus. A missing count requests a map. Extra slots exercise the local
// framing limit without truncating the MessagePack value.
fn reframe(ctx: &[u8], deadline: &[u8], exchange: Option<u8>, locus: Option<u8>) -> Vec<u8> {
    use node115_abci::state::state_file::{EXCHANGE_FIELDS, LOCUS_FIELDS, Record};
    fn record<const N: usize>(
        source: &Record<'_, N>,
        names: [&str; N],
        count: Option<u8>,
        first: &[u8],
    ) -> Vec<u8> {
        let len = count.map(usize::from).unwrap_or(N);
        let mut out = vec![if count.is_some() { 0xdc } else { 0xde }, 0, len as u8];
        for index in 0..len {
            if count.is_none() {
                let name = names[index];
                out.extend([0xd9, name.len() as u8]);
                out.extend(name.as_bytes());
            }
            if index == 0 {
                out.extend(first);
            } else if index < N {
                out.extend(source.fields[index].unwrap());
            } else {
                out.push(0xc0);
            }
        }
        out
    }
    let named = checkpoint(ctx, deadline);
    let source = read_state_file(&named).unwrap();
    let child = record(&source.locus, LOCUS_FIELDS, locus, ctx);
    let mut out = vec![0x81];
    out.extend(text("exchange"));
    out.extend(record(&source.exchange, EXCHANGE_FIELDS, exchange, &child));
    out
}

#[test]
fn exchange_and_locus_layouts_keep_the_status_clock_pair() {
    for exchange in [None, Some(59)] {
        for locus in [None, Some(15), Some(16)] {
            for sequence in [false, true] {
                let ctx = context(sequence, &text(NOW));
                let mut state = InfoStateSnapshot::new(ChainName::Mainnet, HEIGHT, 55);
                for (deadline, expected) in [(UNTIL, ACTIVE), (NOW, CLEAR), (OLD, CLEAR)] {
                    let bytes = reframe(&ctx, &text(deadline), exchange, locus);
                    assert!(
                        apply_exchange_status(&bytes, &mut state).is_some(),
                        "Exchange {exchange:?}, Locus {locus:?}, sequence Context {sequence}"
                    );
                    assert_eq!(reply(&state), expected);
                    assert_eq!(state.vault_now_ms, 55);
                }
            }
        }
    }
}

#[test]
fn positional_clock_errors_leave_the_last_response_intact() {
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, HEIGHT, 55);
    let ctx = context(true, &text(NOW));
    let valid = reframe(&ctx, &text(UNTIL), Some(59), Some(16));
    apply_exchange_status(&valid, &mut state).unwrap();
    assert_eq!(reply(&state), ACTIVE);
    for (parent, child) in [(16, 16), (58, 16), (60, 16), (59, 14), (59, 17)] {
        let bytes = reframe(&ctx, &text(OLD), Some(parent), Some(child));
        assert!(apply_exchange_status(&bytes, &mut state).is_none());
    }
    for bad in [vec![0xc0], text("2023-02-29T12:34:56"), vec![0xc4, 1, b'0']] {
        for bytes in [
            reframe(&ctx, &bad, Some(59), Some(16)),
            reframe(&context(true, &bad), &text(OLD), Some(59), Some(16)),
        ] {
            assert!(apply_exchange_status(&bytes, &mut state).is_none());
            assert_eq!(reply(&state), ACTIVE);
        }
    }
    for cut in 0..valid.len() {
        assert!(apply_exchange_status(&valid[..cut], &mut state).is_none());
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(apply_exchange_status(&trailing, &mut state).is_none());
    assert_eq!(reply(&state), ACTIVE);
    for (chain, height) in [
        (ChainName::Mainnet, HEIGHT + 1),
        (ChainName::Testnet, HEIGHT),
    ] {
        let mut wrong = InfoStateSnapshot::new(chain, height, 55);
        let before = reply(&wrong);
        assert!(apply_exchange_status(&valid, &mut wrong).is_none());
        assert_eq!(reply(&wrong), before);
    }
}
