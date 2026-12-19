use super::*;
use std::{
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket},
};

fn run(future: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { timeout(Duration::from_secs(10), future).await.unwrap() });
}

async fn listener() -> (TcpListener, SocketAddr) {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let destination = server.local_addr().unwrap();
    (server, destination)
}

fn refused() -> (TcpSocket, SocketAddr) {
    // Keep an ephemeral port occupied without calling listen.
    let reserved = TcpSocket::new_v4().unwrap();
    reserved.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let address = reserved.local_addr().unwrap();
    (reserved, address)
}

#[test]
fn disconnected_diagnostic_is_quoted_and_byte_limited() {
    let disconnected =
        |desc: &str| Client::new((Ipv4Addr::LOCALHOST, 0).into(), desc.into()).disconnected();
    let prefix = "TcpClient not connected @@ [self.desc: ";
    assert_eq!(
        disconnected("a\nb").to_string(),
        format!("{prefix}\"a\\nb\"]")
    );
    let exact = "x".repeat(9_998);
    assert_eq!(
        disconnected(&exact).to_string(),
        format!("{prefix}\"{exact}\"[...]]")
    );
    let split = format!("{exact}é");
    assert_eq!(
        disconnected(&split).to_string(),
        format!("{prefix}\"{exact}[...]]")
    );
    let mut client = Client::new((Ipv4Addr::LOCALHOST, 0).into(), "peer".into());
    run(async {
        let write = client.write(b"", 2.0).await.unwrap_err();
        let read = client
            .read_response(0, 6.0, |_| -> Result<()> { panic!("decoder called") })
            .await
            .unwrap_err();
        assert_eq!(write.to_string(), read.to_string());
        assert!(!client.is_connected());
    });
}

#[test]
fn disconnected_budget_counts_quotes_escapes_and_complete_code_points() {
    let prefix = "TcpClient not connected @@ [self.desc: ";
    let peer = |desc| Client::new((Ipv4Addr::LOCALHOST, 0).into(), desc);
    let below = "a".repeat(9_997);
    assert_eq!(
        peer(below.clone()).disconnected().to_string(),
        format!("{prefix}\"{below}\"]")
    );
    // Opening quote plus 9,997 characters leave exactly two escaped bytes.
    assert_eq!(
        peer(format!("{below}\nignored")).disconnected().to_string(),
        format!("{prefix}\"{below}\\n[...]]")
    );
    let room = "a".repeat(9_995);
    assert_eq!(
        peer(format!("{room}🦀tail")).disconnected().to_string(),
        format!("{prefix}\"{room}🦀[...]]")
    );
    // The three bytes left cannot hold the next four-byte character.
    assert_eq!(
        peer(format!("{room}b🦀tail")).disconnected().to_string(),
        format!("{prefix}\"{room}b[...]]")
    );
}

#[test]
fn failed_replacement_preserves_first_stream_success_drops_it() {
    run(async {
        let (server, address) = listener().await;
        let mut client = Client::new(address, "rpc".into());
        client.connect(2.0).await.unwrap();
        let (mut first, _) = server.accept().await.unwrap();
        let (_occupied, bad) = refused();
        client.address = bad;
        let err = client.connect(2.0).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            client.stream.as_ref().unwrap().peer_addr().unwrap(),
            address
        );
        client.write(b"A", 2.0).await.unwrap();
        let mut frame = [0; 6];
        first.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, *b"\0\0\0\x01\0A");
        client.address = address;
        client.connect(2.0).await.unwrap();
        let (_second, _) = server.accept().await.unwrap();
        assert_eq!(first.read(&mut frame).await.unwrap(), 0);
        assert!(client.is_connected());
    });
}

#[test]
fn v6_validation_is_after_dial_and_disposes_successful_socket() {
    run(async {
        // Linux IPv4-mapped IPv6 reaches a v4 loopback listener.
        let (server, destination) = listener().await;
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let mut client = Client::new((mapped, destination.port()).into(), "mapped".into());
        let error = client.connect(2.0).await.unwrap_err();
        assert_eq!(error.to_string(), "ip not v4");
        assert!(!client.is_connected());
        let (mut accepted, _) = server.accept().await.unwrap();
        assert_eq!(accepted.read(&mut [0]).await.unwrap(), 0);
        let (_reserved, addr) = refused();
        let mut other = Client::new((mapped, addr.port()).into(), "refused".into());
        let refused = other.connect(2.0).await.unwrap_err();
        assert_eq!(
            refused.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
    });
}

#[test]
fn forced_raw_and_automatic_writes_share_the_outer_framing() {
    run(async {
        let (server, address) = listener().await;
        let socket = TcpStream::connect(address).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let mut client = Client::new(address, "wire".into());
        client.stream = Some(Stream::new(socket, Ipv4Addr::LOCALHOST, 4000));
        let payload = [9; 1025];
        client.write_inner(&payload, 2.0, true).await.unwrap();
        let mut wire = vec![0; 5 + payload.len()];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[..5], &[0, 0, 4, 1, 0]);
        assert_eq!(&wire[5..], &payload);

        client.write(&payload, 2.0).await.unwrap();
        let encoded = crate::lz4::compress_prepend_size(&payload).unwrap();
        wire.resize(5 + encoded.len(), 0);
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[..4], &(encoded.len() as u32).to_be_bytes());
        assert_eq!(wire[4], 1);
        assert_eq!(&wire[5..], encoded);
        assert!(client.is_connected());
    });
}

#[test]
fn failed_write_clears_stream_even_before_the_first_byte() {
    run(async {
        let (server, address) = listener().await;
        let mut socket = TcpStream::connect(address).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        socket.shutdown().await.unwrap();
        let mut client = Client::new(address, "closed".into());
        client.stream = Some(Stream::new(socket, Ipv4Addr::LOCALHOST, address.port()));
        let error = client.write(&[1, 2, 3], 20.0).await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert!(!client.is_connected());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    });
}

#[test]
fn cancelled_read_retains_socket_but_elapsed_deadline_clears_it() {
    run(async {
        let (server, address) = listener().await;
        let mut client = Client::new(address, "test".into());
        client.connect(2.0).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        {
            let mut pending = pin!(client.read_response(12, 6.0, |_| Ok(())));
            assert!(
                pending
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert!(client.is_connected());
        let error = client.read_response(12, 0.0, |_| Ok(())).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "lu::timeout TcpClient read test: deadline has elapsed"
        );
        assert!(!client.is_connected());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    });
}

#[test]
fn read_deadline_precedes_decode_and_decode_or_limit_failure_clears_stream() {
    run(async {
        let (server, address) = listener().await;
        let mut client = Client::new(address, "rpc".into());
        client.connect(2.0).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        peer.write_all(&[0, 0, 0, 2, 0, 3, 4]).await.unwrap();
        let error = client
            .read_response(2, 6.0, |b| -> Result<()> {
                assert_eq!(b, [3, 4]);
                bail!("bad reply")
            })
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "bad reply");
        assert!(!client.is_connected());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        client.connect(2.0).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        peer.write_all(&[0, 0, 0, 3, 0]).await.unwrap();
        let error = client.read_response(2, 6.0, |_| Ok(())).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<crate::tcp::TcpError>(),
            Some(crate::tcp::TcpError::OverLimit {
                payload_len: 3,
                maximum: 2
            })
        ));
        assert!(!client.is_connected());
    });
}

#[test]
fn rpc_writes_before_reading_and_passes_only_the_body_to_decode() {
    run(async {
        let (server, address) = listener().await;
        let responder = tokio::spawn(async move {
            let (mut peer, _) = server.accept().await.unwrap();
            let mut frame = [0; 7];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, [0, 0, 0, 2, 0, 7, 8]);
            peer.write_all(&[0, 0, 0, 1, 0, 42]).await.unwrap();
        });
        let mut client = Client::new(address, "exchange".into());
        let body = client
            .rpc(|| Ok(vec![7, 8]), |bytes| Ok(bytes.to_vec()))
            .await
            .unwrap();
        assert_eq!(body, [42]);
        assert!(client.is_connected());
        responder.await.unwrap();
    });
}

#[test]
fn queue_rechecks_age_after_connect_and_saturates_drop_count() {
    run(async {
        let (server, address) = listener().await;
        let mut worker = Outbound::new(address, "queue".into());
        let queued = Instant::now();
        let edge = queued + Duration::from_secs(5);
        let late = edge + Duration::from_nanos(1);
        worker.dropped = u64::MAX;
        assert!(
            !worker
                .send_at(queued, b"a", || late, cached_arguments)
                .await
        );
        assert!(!worker.client.is_connected());
        assert_eq!(worker.dropped(), u64::MAX);
        let mut samples = [edge, edge, late].into_iter();
        assert!(
            !worker
                .send_at(queued, b"b", || samples.next().unwrap(), cached_arguments)
                .await
        );
        assert!(worker.client.is_connected());
        assert!(worker.reject_before.is_none());
        assert_eq!(worker.dropped(), 1);
        assert!(
            worker
                .send_at(queued, b"c", || edge, cached_arguments)
                .await
        );
        let (mut peer, _) = server.accept().await.unwrap();
        let mut frame = [0; 6];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, [0, 0, 0, 1, 0, b'c']);
        assert_eq!(worker.dropped(), 1);
    });
}

#[test]
fn retry_at_two_seconds_discards_preconnect_items_including_first_recovery() {
    run(async {
        let (_reserved, refused_address) = refused();
        let mut worker = Outbound::new(refused_address, "queue".into());
        let failed = Instant::now();
        assert!(
            !worker
                .send_at(failed, b"x", || failed, cached_arguments)
                .await
        );
        assert_eq!(worker.failed_at, Some(failed));
        assert_eq!(worker.dropped(), 1);
        let (server, address) = listener().await;
        worker.client.address = address;
        let retry = failed + Duration::from_secs(2);
        let earlier = retry - Duration::from_nanos(1);
        assert!(
            !worker
                .send_at(earlier, b"a", || earlier, cached_arguments)
                .await
        );
        assert!(!worker.client.is_connected());
        assert_eq!(worker.dropped(), 2);
        assert!(
            !worker
                .send_at(earlier, b"b", || retry, cached_arguments)
                .await
        );
        assert!(worker.client.is_connected());
        assert_eq!(worker.reject_before, Some(retry));
        assert!(worker.failed_at.is_none());
        assert_eq!(worker.dropped(), 1);
        assert!(
            worker
                .send_at(retry, b"c", || retry, cached_arguments)
                .await
        );
        let (mut peer, _) = server.accept().await.unwrap();
        let mut frame = [0; 6];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, [0, 0, 0, 1, 0, b'c']);
        worker.client.stream = None;
        let next = retry + Duration::from_secs(1);
        assert!(!worker.send_at(retry, b"d", || next, cached_arguments).await);
        assert_eq!(worker.reject_before, Some(next));
        assert_eq!(worker.dropped(), 1);
    });
}

#[test]
fn rpc_alert_distinguishes_wire_rejection_from_codec_failure() {
    run(async {
        let (server, address) = listener().await;
        let mut client = Client::new(address, "a\nb".into());
        client.connect(2.0).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let mut messages = vec![];

        // Equality admits the body. The next header alone must be sufficient
        // to reject the frame, even when its marker requests decompression.
        peer.write_all(&[0, 0, 0, 2, 0, 7, 8, 255, 255, 255, 255, 1])
            .await
            .unwrap();
        let data = client
            .read_response_with_alert(
                2,
                6.0,
                |msg| messages.push(msg.to_string()),
                |bytes, limit, mode, description| {
                    assert_eq!((limit, mode, description), (2, true, "a\nb"));
                    Ok(bytes.to_vec())
                },
            )
            .await
            .unwrap();
        assert_eq!(data, [7, 8]);
        assert!(client.is_connected());
        assert!(messages.is_empty());
        let reject_decode = |_: &[u8], _: u64, _: bool, _: &str| -> Result<()> {
            panic!("decoder received a rejected response")
        };
        let error = client
            .read_response_with_alert(2, 6.0, |msg| messages.push(msg.to_string()), reject_decode)
            .await
            .unwrap_err();
        assert_eq!(
            messages,
            [r#"tcp read bytes over limit @@ [desc: "a\nb"] @ [len: 4294967295] @ [max_len: 2]"#]
        );
        assert_eq!(
            error.to_string(),
            "tcp::read_bytes over limit @@ [len: 4294967295] @ [max_len: 2]"
        );
        assert!(!client.is_connected());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);

        // A declared LZ4 size above the budget is a separate failure.
        client.connect(2.0).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        peer.write_all(&[0, 0, 0, 4, 1, 5, 0, 0, 0]).await.unwrap();
        let error = client
            .read_response_with_alert(4, 6.0, |msg| messages.push(msg.to_string()), reject_decode)
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::Lz4Error>(),
            Some(&crate::Lz4Error::Decode(
                node115_lz4_decode::DecodeError::Limit
            ))
        );
        assert_eq!(messages.len(), 1);
        assert!(!client.is_connected());
    });
}
