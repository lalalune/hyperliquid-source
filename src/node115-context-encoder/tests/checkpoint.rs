#[path = "../src/checkpoint.rs"]
mod checkpoint;
use checkpoint::checkpoint_through_context;
use node115_context_encoder::{
    Context, Hardfork, Mode, OutsideTimestampProfile, Timestamp, encode,
};

fn sample() -> Context {
    let time = Timestamp {
        packed_date: 16,
        seconds: 86399,
        nanos: 1_999_999_999,
    };
    Context {
        hardfork_height: 127,
        hardfork: Hardfork {
            version: 128,
            round: 256,
        },
        height: 65536,
        tx_index: Some(u64::MAX),
        round: 1,
        time,
        prev_time: time,
        next_oid: 2,
        next_lid: 3,
        next_twap_id: 4,
        system_nonce: 5,
        use_system_nonce: true,
        mac: 6,
    }
}

#[test]
fn checkpoint_stops_before_cls() {
    let ctx = sample();
    for (mode, prefix) in [
        (
            Mode::Map,
            &b"\x81\xa8exchange\xde\x00\x3b\xa5locus\xde\x00\x11\xa3ctx"[..],
        ),
        (Mode::Sequence, &b"\x91\xdc\x00\x3b\xdc\x00\x11"[..]),
    ] {
        let bytes = checkpoint_through_context(&ctx, mode).unwrap();
        assert_eq!(
            bytes.strip_prefix(prefix).unwrap(),
            encode(&ctx, mode).unwrap()
        );
    }
}

#[test]
fn invalid_second_timestamp_returns_no_fragment() {
    let mut ctx = sample();
    ctx.prev_time.nanos = 2_000_000_000;
    for mode in [Mode::Map, Mode::Sequence] {
        assert_eq!(
            checkpoint_through_context(&ctx, mode),
            Err(OutsideTimestampProfile)
        );
    }
}
