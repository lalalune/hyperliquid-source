// SPDX-License-Identifier: MIT
use info_api::global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use node115_checkpoint_clock_text::{advance_expanded_checkpoint, ClockWords, ExpandedClockStep};
use std::net::Ipv4Addr;

const NOW: ClockWords = ClockWords {
    date_word: 0xfd03c6,
    seconds: 45_296,
    nanos: 123_456_789,
};
const DEADLINE: ClockWords = ClockWords {
    nanos: NOW.nanos + 1,
    ..NOW
};
const ACTIVE: &str = r#"{"specialStatuses":["time=2024-02-29 12:34:56.123456789 before post_only_until_time=2024-02-29 12:34:56.123456790"],"time":1709210096123}"#;
const CLEAR: &str = r#"{"specialStatuses":null,"time":1709210096123}"#;

fn write(image: &mut [u8], offset: usize, clock: ClockWords) {
    image[offset..offset + 4].copy_from_slice(&clock.date_word.to_le_bytes());
    image[offset + 4..offset + 8].copy_from_slice(&clock.seconds.to_le_bytes());
    image[offset + 8..offset + 12].copy_from_slice(&clock.nanos.to_le_bytes());
}

fn reply(state: &InfoStateSnapshot) -> String {
    let response = InfoApiServer::new(state.clone()).handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"exchangeStatus"}"#,
        0.0,
    );
    assert_eq!(response.status, 200);
    response.body
}

#[test]
fn expanded_replay_crosses_deadline_without_changing_millisecond() {
    let mut image = [0u8; 0x4e38];
    image[0x28..0x30].copy_from_slice(&41u64.to_le_bytes());
    image[0x4d08..0x4d10].copy_from_slice(&1000u64.to_le_bytes());
    write(&mut image, 0x60, NOW);
    write(&mut image, 0x4e04, DEADLINE);
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, 41, 55);
    state.apply_exchange_status(&image).unwrap();
    assert_eq!(reply(&state), ACTIVE);
    for incoming in [
        DEADLINE,
        NOW,
        ClockWords {
            nanos: DEADLINE.nanos + 1,
            ..NOW
        },
    ] {
        state.height += 1;
        assert!(matches!(
            advance_expanded_checkpoint(&mut image, incoming, state.height),
            ExpandedClockStep::Bucket { .. }
        ));
        state.apply_exchange_status(&image).unwrap();
        assert_eq!(reply(&state), CLEAR);
        assert_eq!(state.vault_now_ms, 55);
    }
}

#[test]
fn compact_refusals_leave_the_existing_reply_intact() {
    let mut image = [0u8; 0x42c8];
    image[0x28..0x30].copy_from_slice(&41u64.to_le_bytes());
    write(&mut image, 0x60, NOW);
    write(&mut image, 0x4294, DEADLINE);
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, 41, 55);
    state.apply_exchange_status(&image).unwrap();
    assert_eq!(reply(&state), ACTIVE);
    assert!(state.apply_exchange_status(&image[..0x42c7]).is_none());
    for offset in [0x28, 0x60, 0x4294] {
        let mut bad = image;
        bad[offset] ^= 1;
        assert!(state.apply_exchange_status(&bad).is_none());
        assert_eq!(reply(&state), ACTIVE);
    }
    write(&mut image, 0x60, DEADLINE);
    state.apply_exchange_status(&image).unwrap();
    assert_eq!(reply(&state), CLEAR);
}
