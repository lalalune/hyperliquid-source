//! RE-012, node #115. The typed reader at 0x2b79e30 decodes a prefix
//! after collecting a complete frame. Each decoder has a fresh budget.
#![cfg(feature = "async-tcp")]

use net_utils::{
    Direction::In,
    TcpError,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
    tcp::asynchronous::Stream,
};
use std::{net::Ipv4Addr, time::Duration};
use tokio::io::AsyncWriteExt;

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test)
}

fn frame(marker: u8, bytes: &[u8]) -> Vec<u8> {
    let mut wire = (bytes.len() as u32).to_be_bytes().to_vec();
    wire.push(marker);
    wire.extend_from_slice(bytes);
    wire
}

fn reader(wire: &[u8], port: u16) -> Stream<&[u8]> {
    Stream::new(wire, Ipv4Addr::new(192, 0, 2, 113), port)
}

#[test]
fn timed_greeting_consumes_one_complete_frame_and_accepts_a_suffix() {
    run(async {
        let mut body = vec![1, 251, 1, 0, 252, 0, 0, 0, 0];
        body.resize(1_000, 0xff);
        let mut wire = frame(0, &body);
        // Encoded length 9, declared capacity 10, decoded size 4, prefix 3.
        wire.extend(frame(1, &[10, 0, 0, 0, 0x40, 0, 0, 0, 55]));
        let mut stream = reader(&wire, 4002);
        assert_eq!(
            stream.read_greeting("peer").await.unwrap(),
            TcpGreeting {
                send_abci: true,
                broadcast_group: BroadcastGroup::SplitClientBlocks,
                id: TcpId::Live,
            }
        );
        assert_eq!(stream.totals(In).requested, 1_005);
        let greeting = stream.read_greeting("peer").await.unwrap();
        assert!(!greeting.send_abci);
        assert_eq!(greeting.broadcast_group, BroadcastGroup::Default);
        assert_eq!(stream.totals(In).requested, 1_019);
    });
}

#[test]
fn greeting_limits_wire_before_payload_and_codec_after_decompression() {
    run(async {
        let mut stream = reader(&[0, 0, 3, 233, 1], 4003);
        let error = stream.read_greeting("peer").await.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<TcpError>(),
            Some(TcpError::OverLimit {
                payload_len: 1_001,
                maximum: 1_000
            })
        ));
        assert_eq!(stream.totals(In).requested, 5);
        // The six-byte compressed body expands to a one-byte boolean.
        // The next scalar is missing. A fresh decoder reports a truncation.
        let wire = frame(1, &[1, 0, 0, 0, 0x10, 0]);
        let err = reader(&wire, 4004).read_greeting("peer").await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "TcpRead::bincode err: UnexpectedEnd { additional: 1 }"
        );

        // Both enum tags claim four bytes even with single-byte encodings.
        let wire = frame(0, &[0, 0, 0]);
        for limit in [8, 9] {
            let result = reader(&wire, 4004)
                .read_bincode::<TcpGreeting>(false, "peer", limit, false)
                .await;
            if limit == 8 {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "TcpRead::bincode err: LimitExceeded"
                );
            } else {
                assert_eq!(result.unwrap().broadcast_group, BroadcastGroup::Default);
            }
        }
    });
}

#[test]
fn greeting_error_precedence_preserves_the_typed_diagnostic() {
    run(async {
        for (bytes, message) in [
            ([2, 2, 1], "InvalidBooleanValue(2)"),
            (
                [0, 2, 1],
                r#"UnexpectedVariant { type_name: "BroadcastGroup", allowed: Range { min: 0, max: 1 }, found: 2 }"#,
            ),
            (
                [0, 0, 1],
                r#"UnexpectedVariant { type_name: "TcpId", allowed: Range { min: 0, max: 0 }, found: 1 }"#,
            ),
        ] {
            let wire = frame(0, &bytes);
            let error = reader(&wire, 4004).read_greeting("peer").await.unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("TcpRead::bincode err: {message}")
            );
        }
    });
}

#[test]
fn greeting_stalls_in_header_before_typed_decode() {
    run(async {
        tokio::time::pause();
        let (socket, mut peer) = tokio::io::duplex(5);
        peer.write_all(&[0, 0, 0, 3]).await.unwrap();
        let mut stream = Stream::new(socket, Ipv4Addr::new(192, 0, 2, 114), 4002);
        let start = tokio::time::Instant::now();
        let err = stream.read_greeting("peer").await.unwrap_err();
        assert!(start.elapsed() >= Duration::from_secs(40));
        assert_eq!(
            err.to_string(),
            "lu::timeout tcp_bytes: deadline has elapsed"
        );
        assert_eq!(stream.totals(In).requested, 5);
    });
}

#[cfg(feature = "tcp-client")]
#[test]
fn rpc_codec_error_uses_its_own_prefix_and_disconnects() {
    use net_utils::tcp::client::Client;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let mut client = Client::new(listener.local_addr().unwrap(), "rpc".into());
            client.connect(2.0).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            peer.write_all(&frame(0, &[1, 0xaa])).await.unwrap();
            assert!(
                client
                    .read_bincode_response::<bool>(40_000_000, 6.0)
                    .await
                    .unwrap()
            );
            assert!(client.is_connected());
            peer.write_all(&frame(0, &[2])).await.unwrap();
            let err = client
                .read_bincode_response::<bool>(40_000_000, 6.0)
                .await
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                "TcpClient::read_bincode_response decode err: InvalidBooleanValue(2)"
            );
            assert!(!client.is_connected());
        });
}

#[test]
fn only_blocking_decode_forces_the_process_argument_cache() {
    // The initializer at 0x1568de0 rejects a selected /cham/ path ending in '/'.
    // Use a fresh process so another read cannot have initialized the cache.
    const PATH: &str = "/fixture/cham/";
    if !std::env::args().any(|arg| arg == PATH) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .arg(PATH)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let wire = frame(0, &[1]);
    let read = |blocking| {
        let mut stream = reader(&wire, 4005);
        rt.block_on(stream.read_bincode::<bool>(false, "peer", 1, blocking))
    };
    assert!(read(false).unwrap());
    let panic = std::panic::catch_unwind(|| read(true)).unwrap_err();
    let message = panic.downcast_ref::<&str>().unwrap();
    assert!(message.contains("arg.ends_with"), "{message}");
}

#[test]
fn greeting_charges_before_fetching_each_field_and_retains_failed_charges() {
    use bincode_fork::{Decode, DecodeError::LimitExceeded, DecoderImpl, SliceReader, standard};

    // #115 0x2ce1590 reads a bool, then calls 0x2cd79c0 twice. Each
    // tag charges four even when the wire representation is shorter.
    let wire = [1, 251, 1, 0, 0, 0xaa];
    let max = u64::MAX;
    for (initial, limit, charge, consumed) in [
        (0, 0, 1, 0),
        (0, 1, 5, 1),
        (0, 4, 5, 1),
        (0, 5, 9, 4),
        (0, 8, 9, 4),
        (max, max, max, 0),
        (max - 1, max, max, 1),
        (max - 6, max, max - 1, 4),
    ] {
        let mut decoder = DecoderImpl::with_initial_bytes_read(
            SliceReader::new(&wire),
            standard().with_limit_bytes(limit),
            initial,
        );
        assert_eq!(TcpGreeting::decode(&mut decoder), Err(LimitExceeded));
        assert_eq!(decoder.bytes_read(), charge);
        assert_eq!(decoder.reader().remaining(), &wire[consumed..]);
    }
    for (config, charge) in [(standard(), 0), (standard().with_limit_bytes(9), 9)] {
        let mut decoder = DecoderImpl::new(SliceReader::new(&wire), config);
        let greeting = TcpGreeting::decode(&mut decoder).unwrap();
        assert_eq!(greeting.broadcast_group, BroadcastGroup::SplitClientBlocks);
        assert_eq!(decoder.bytes_read(), charge);
        assert_eq!(decoder.reader().remaining(), &[0xaa]);
    }
}

#[test]
fn broadcast_group_and_tcp_id_implement_independent_bincode_codecs() {
    use bincode_fork::{
        AllowedEnumVariants, Decode, DecodeError, decode_from_slice, encode_to_vec, standard,
    };

    // Standalone round-trips match the 0x2ce1590 / 0x2cd79c0 varint wire tags.
    for (group, wire) in [
        (BroadcastGroup::Default, &[0u8][..]),
        (BroadcastGroup::SplitClientBlocks, &[1u8][..]),
    ] {
        assert_eq!(encode_to_vec(&group, standard()).unwrap(), wire);
        assert_eq!(decode_from_slice::<BroadcastGroup>(wire, standard()).unwrap(), (group, 1));
    }
    assert_eq!(encode_to_vec(&TcpId::Live, standard()).unwrap(), &[0u8]);
    assert_eq!(
        decode_from_slice::<TcpId>(&[0u8], standard()).unwrap(),
        (TcpId::Live, 1)
    );

    // Multi-byte varint encodings (u16 tag 251) and out-of-range discriminants
    assert_eq!(
        decode_from_slice::<BroadcastGroup>(&[251, 1, 0], standard()).unwrap(),
        (BroadcastGroup::SplitClientBlocks, 3)
    );
    assert_eq!(
        decode_from_slice::<BroadcastGroup>(&[2], standard()),
        Err(DecodeError::UnexpectedVariant {
            type_name: "BroadcastGroup",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
            found: 2,
        })
    );
    assert_eq!(
        decode_from_slice::<TcpId>(&[1], standard()),
        Err(DecodeError::UnexpectedVariant {
            type_name: "TcpId",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 0 },
            found: 1,
        })
    );

    // Standalone enum decode still charges 4 bytes (u32) against the limit.
    assert_eq!(
        decode_from_slice::<BroadcastGroup>(&[0], standard().with_limit_bytes(3)),
        Err(DecodeError::LimitExceeded)
    );
    assert_eq!(
        decode_from_slice::<TcpId>(&[0], standard().with_limit_bytes(3)),
        Err(DecodeError::LimitExceeded)
    );
    let mut dec = bincode_fork::DecoderImpl::new(
        bincode_fork::SliceReader::new(&[0]),
        standard().with_limit_bytes(4),
    );
    assert_eq!(TcpId::decode(&mut dec).unwrap(), TcpId::Live);
    assert_eq!(dec.bytes_read(), 4);
}
