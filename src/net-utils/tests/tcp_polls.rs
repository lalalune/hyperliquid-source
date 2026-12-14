//! RE-012, node #115. The two chunk cursors start on opposite sides of
//! the prefix (0x5ab6052 and 0x2b799fc). These tests require no network.
use std::io::{self, Write};

#[derive(Default)]
struct Writes(Vec<usize>);

impl Write for Writes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.push(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn compression_allocation_checks_the_product_before_division() {
    use net_utils::lz4::max_compressed_len;
    assert_eq!(max_compressed_len(1025), Some(1151));
    assert_eq!(max_compressed_len(65_534), Some(72_111));
    assert_eq!(max_compressed_len(65_535), Some(72_112));
    let limit = usize::MAX / 110;
    assert_eq!(max_compressed_len(limit), Some(limit * 110 / 100 + 24));
    assert_eq!(max_compressed_len(limit + 1), None);
}

#[test]
fn outgoing_chunks_include_the_five_byte_prefix() {
    for (size, expected) in [
        (3_999_995, vec![4_000_000]),
        (3_999_996, vec![4_000_000, 1]),
        (8_000_000, vec![4_000_000, 4_000_000, 5]),
    ] {
        let mut sink = Writes::default();
        let result = net_utils::write_frame(&mut sink, &vec![0; size], 3999).unwrap();
        assert_eq!(result, (size + 5, false));
        assert_eq!(sink.0, expected);
    }
}

#[cfg(feature = "async-tcp")]
mod asynchronous {
    use super::*;
    use net_utils::tcp::asynchronous::{Stream, Totals};
    use net_utils::{
        Direction::{In, Out},
        Lz4Error, TcpError,
    };
    use std::net::Ipv4Addr;
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    fn run(f: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f);
    }

    #[cfg(feature = "tcp-reports")]
    #[test]
    fn a_manual_stream_fixes_reporting_mode_for_both_maps() {
        use net_utils::tcp::asynchronous::enable_reports;
        let _stream = Stream::new((), Ipv4Addr::new(192, 0, 2, 88), 4002);
        run(async {
            assert!(!enable_reports(
                String::new(),
                tokio::runtime::Handle::current()
            ));
        });
    }

    struct Fragmented {
        input: &'static [u8],
        pause: bool,
    }

    impl AsyncRead for Fragmented {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.pause = !self.pause;
            if self.pause {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some((byte, rest)) = self.input.split_first() {
                buf.put_slice(&[*byte]);
                self.input = rest;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn suspended_header_preserves_progress_and_charges_only_once() {
        // Outer and inner state 3 at 0x2b78216, followed by 0x2b78225.
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let mut s = Stream::new(
            Fragmented {
                input: &[1, 2, 3, 4, 0xfe],
                pause: false,
            },
            ip,
            4002,
        );
        let observer = Stream::new(io::empty(), ip, 4002);
        let mut cx = Context::from_waker(Waker::noop());
        let mut f = pin!(s.read_header());
        assert_eq!(observer.totals(In).requested, 0);
        for _ in 0..5 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
            assert_eq!(observer.totals(In).requested, 5);
        }
        assert!(matches!(
            f.as_mut().poll(&mut cx),
            Poll::Ready(Ok((0x0102_0304, 0xfe)))
        ));
        assert_eq!(observer.totals(In).requested, 5);
        assert_eq!(observer.totals(Out).requested, 0);
        assert_eq!(Stream::new(io::empty(), ip, 4001).totals(In).requested, 0);
    }

    #[test]
    fn early_eof_and_cancellation_retain_the_request() {
        let ip = Ipv4Addr::new(192, 0, 2, 2);
        let mut s = Stream::new(&[1, 2][..], ip, 4002);
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Err(err)) = pin!(s.read_header()).poll(&mut cx) else {
            panic!()
        };
        let err = err.downcast::<io::Error>().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(err.to_string(), "early eof");
        assert_eq!(s.totals(In).requested, 5);
        let mut stalled = Stream::new(
            Fragmented {
                input: &[],
                pause: false,
            },
            ip,
            4002,
        );
        let mut buffer = [0; 9];
        assert!(
            pin!(stalled.read_exact(&mut buffer))
                .poll(&mut cx)
                .is_pending()
        );
        assert_eq!(s.totals(In).requested, 14);
        assert!(matches!(
            pin!(stalled.read_exact(&mut [])).poll(&mut cx),
            Poll::Ready(Ok(0))
        ));
    }

    #[test]
    fn prefix_admission_and_lz4_accounting_are_separate() {
        run(async {
            let ip = Ipv4Addr::new(192, 0, 2, 3);
            // 0x2b7903f accepts equality. Marker 2 is raw (0x2b791c6).
            // The second block has capacity 6 but contains just one literal.
            let wire = [
                0, 0, 0, 1, 2, 0x42, 0, 0, 0, 6, 1, 6, 0, 0, 0, 0x10, 0xaa, 0, 0, 0, 7, 0,
            ];
            let mut s = Stream::new(&wire[..], ip, 4001);
            assert_eq!(s.read_frame(1, false).await.unwrap(), [0x42]);
            assert_eq!(s.totals(In).blocks, 0);
            assert_eq!(s.read_frame(6, true).await.unwrap(), [0xaa]);
            assert_eq!(
                s.totals(In),
                Totals {
                    requested: 17,
                    raw: 1,
                    encoded: 6,
                    blocks: 1
                }
            );
            let error = s.read_frame(6, true).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                "tcp::read_bytes over limit @@ [len: 7] @ [max_len: 6]"
            );
            assert!(matches!(
                error.downcast_ref::<TcpError>(),
                Some(TcpError::OverLimit {
                    payload_len: 7,
                    maximum: 6
                })
            ));
            assert_eq!(s.totals(In).requested, 22);

            let mut bad = Stream::new(&[0, 0, 0, 5, 1, 6, 0, 0, 0, 0][..], ip, 4001);
            let err = bad.read_frame(5, false).await.unwrap_err();
            assert!(matches!(
                err.downcast_ref::<Lz4Error>(),
                Some(Lz4Error::Decode(node115_lz4_decode::DecodeError::Limit))
            ));
            assert_eq!(
                s.totals(In),
                Totals {
                    requested: 32,
                    raw: 1,
                    encoded: 6,
                    blocks: 1
                }
            );
        });
    }

    #[cfg(feature = "tcp-client")]
    #[test]
    fn response_decoder_receives_the_full_budget_mode_and_description() {
        run(async {
            use net_utils::tcp::client::Client;
            use tokio::io::AsyncWriteExt;
            let server = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let address = server.local_addr().unwrap();
            let mut client = Client::new(address, "reply".into());
            client.connect(2.0).await.unwrap();
            let (mut peer, _) = server.accept().await.unwrap();
            // First frame decodes to one byte, the wire body is six bytes.
            peer.write_all(&[0, 0, 0, 6, 1, 6, 0, 0, 0, 0x10, 42, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let result = client
                .read_response_with(40_000_000, 6.0, |b, limit, mode, desc| {
                    assert_eq!((limit, mode, desc), (40_000_000, true, "reply"));
                    assert_eq!(b, [42]);
                    Ok(b[0])
                })
                .await
                .unwrap();
            assert_eq!(result, 42);
            let owned = String::from("consumed once");
            let response = client
                .read_response(0, 6.0, move |b| {
                    assert!(b.is_empty());
                    Ok(owned)
                })
                .await
                .unwrap();
            assert_eq!(response, "consumed once");
            assert!(client.is_connected());
        });
    }

    #[test]
    fn limit_alert_quotes_the_description_but_the_error_omits_it() {
        run(async {
            let wire = [0xff, 0xff, 0xff, 0xff, 1];
            let mut stream = Stream::new(&wire[..], Ipv4Addr::new(192, 0, 2, 89), 4002);
            let mut alerts = Vec::new();
            let err = stream
                .read_bytes(true, "a\nb", 11_000_000, |msg| alerts.push(msg.to_string()))
                .await
                .unwrap_err();
            assert_eq!(
                alerts,
                [
                    r#"tcp read bytes over limit @@ [desc: "a\nb"] @ [len: 4294967295] @ [max_len: 11000000]"#
                ]
            );
            assert_eq!(
                err.to_string(),
                "tcp::read_bytes over limit @@ [len: 4294967295] @ [max_len: 11000000]"
            );
            assert_eq!(stream.totals(In).requested, 5);
        });
    }

    #[test]
    fn progress_follows_completed_body_chunks() {
        // Capture only the stdout of this case, with the harness capture disabled.
        const CHILD: &str = "NET_UTILS_PROGRESS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let exe = std::env::current_exe().unwrap();
            let output = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "asynchronous::progress_follows_completed_body_chunks",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            let name = exe.file_name().unwrap().to_str().unwrap();
            let lines: Vec<_> = stdout
                .lines()
                .filter(|line| line.contains("WARN >>>"))
                .collect();
            assert_eq!(lines.len(), 3, "{stdout}");
            for (line, progress) in
                lines
                    .into_iter()
                    .zip(["4000000/4000000", "4000000/4000001", "4000001/4000001"])
            {
                let (timestamp, rest) = line.split_at(24);
                chrono::NaiveDateTime::parse_from_str(timestamp, "%Y-%m-%dT%H:%M:%S%.3fZ").unwrap();
                assert_eq!(
                    rest,
                    format!(" WARN >>> {name} @@ reading bytes for peer: {progress}")
                );
                assert!(stdout.contains(&format!("{line}\n\n")));
            }
            return;
        }
        run(async {
            for (len, received) in [
                (3_999_999u32, 3_999_999),
                (4_000_000, 3_999_999),
                (4_000_000, 4_000_000),
                (4_000_001, 4_000_001),
            ] {
                let mut wire = len.to_be_bytes().to_vec();
                wire.resize(5 + received, 0);
                let mut stream = Stream::new(&wire[..], Ipv4Addr::new(192, 0, 2, 90), 4002);
                let result = stream
                    .read_bytes(false, "peer", u64::from(len), |_| {
                        panic!("unexpected alert")
                    })
                    .await;
                if received < len as usize {
                    assert_eq!(
                        result.unwrap_err().downcast::<io::Error>().unwrap().kind(),
                        io::ErrorKind::UnexpectedEof
                    );
                } else {
                    assert_eq!(result.unwrap().len(), received);
                }
            }
        });
    }

    #[test]
    fn header_deadline_is_optional_and_distinct_from_body_expiry() {
        use tokio::io::AsyncWriteExt;
        run(async {
            tokio::time::pause();
            let ip = Ipv4Addr::new(192, 0, 2, 91);
            let (reader, _writer) = tokio::io::duplex(5);
            let mut stream = Stream::new(reader, ip, 4002);
            let start = tokio::time::Instant::now();
            let error = stream.read_frame(1, true).await.unwrap_err();
            assert!((40_000..40_010).contains(&start.elapsed().as_millis()));
            assert_eq!(
                error.to_string(),
                "lu::timeout tcp_bytes: deadline has elapsed"
            );
            assert_eq!(stream.totals(In).requested, 5);

            let (reader, mut writer) = tokio::io::duplex(5);
            let mut stream = Stream::new(reader, ip, 4003);
            let error = {
                let mut frame = pin!(stream.read_frame(1, false));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(frame.as_mut().poll(&mut cx).is_pending());
                tokio::time::advance(Duration::from_secs(41)).await;
                assert!(frame.as_mut().poll(&mut cx).is_pending());
                writer.write_all(&[0, 0, 0, 1, 0]).await.unwrap();
                let start = tokio::time::Instant::now();
                let error = frame.await.unwrap_err();
                assert!((20_000..20_010).contains(&start.elapsed().as_millis()));
                error
            };
            assert_eq!(
                error.to_string(),
                "lu::timeout tcp_read_exact: deadline has elapsed"
            );
            assert_eq!(stream.totals(In).requested, 6);
        });
    }

    #[test]
    fn body_expiry_restarts_after_the_first_four_million_bytes() {
        use tokio::io::AsyncWriteExt;
        run(async {
            tokio::time::pause();
            let (reader, mut writer) = tokio::io::duplex(4_000_005);
            let mut stream = Stream::new(reader, Ipv4Addr::new(192, 0, 2, 92), 4002);
            writer.write_all(&[0, 0x3d, 9, 1, 0]).await.unwrap();
            {
                let mut frame = pin!(stream.read_frame(4_000_001, true));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(frame.as_mut().poll(&mut cx).is_pending());
                tokio::time::advance(Duration::from_secs(19)).await;
                writer.write_all(&vec![1; 4_000_000]).await.unwrap();
                assert!(frame.as_mut().poll(&mut cx).is_pending());
                let start = tokio::time::Instant::now();
                let err = frame.await.unwrap_err();
                assert!((20_000..20_010).contains(&start.elapsed().as_millis()));
                assert_eq!(
                    err.to_string(),
                    "lu::timeout tcp_read_exact: deadline has elapsed"
                );
            }
            assert_eq!(stream.totals(In).requested, 4_000_006);
        });
    }

    #[test]
    fn truncated_payload_stops_after_the_first_requested_chunk() {
        run(async {
            let mut s = Stream::new(
                &[0, 0x7a, 0x12, 1, 0][..],
                Ipv4Addr::new(192, 0, 2, 4),
                4000,
            );
            let error = s.read_frame(8_000_001, true).await.unwrap_err();
            assert_eq!(
                error.downcast::<io::Error>().unwrap().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert_eq!(s.totals(In).requested, 4_000_005);
        });
    }

    #[test]
    fn each_wire_chunk_starts_its_own_timer_and_charges_once() {
        run(async {
            use tokio::time::{advance, pause};
            pause();
            let ip = Ipv4Addr::new(192, 0, 2, 45);
            let (output, mut input) = tokio::io::duplex(3_999_999);
            let mut sender = Stream::new(output, ip, 3998);
            let observer = Stream::new(io::empty(), ip, 3998);
            let bytes = vec![5; 4_000_000];
            let mut cx = Context::from_waker(Waker::noop());
            // One byte of the first chunk cannot fit. Free one byte
            // just before the original deadline.
            let mut task = pin!(sender.write_frame(&bytes, None));
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(observer.totals(Out).requested, 4_000_000);
            advance(Duration::from_secs(19)).await;
            let mut byte = [0];
            let mut buf = ReadBuf::new(&mut byte);
            assert!(Pin::new(&mut input).poll_read(&mut cx, &mut buf).is_ready());
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(observer.totals(Out).requested, 4_000_005);
            advance(Duration::from_secs(1)).await;
            assert!(task.as_mut().poll(&mut cx).is_pending());
            advance(Duration::from_secs(19)).await;
            let err = tokio::time::timeout(Duration::from_millis(2), task)
                .await
                .expect("second chunk did not expire")
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                "lu::timeout tcp_chunk: deadline has elapsed"
            );
            assert_eq!(observer.totals(Out).requested, 4_000_005);
        });
    }

    #[test]
    fn write_policy_checks_both_endpoint_exceptions_and_size_edges() {
        run(async {
            for port in [3997, 3998, 3999, 4000] {
                for n in [1024, 1025, 65534, 65535] {
                    let bytes = vec![7; n];
                    let mut wire = Vec::new();
                    let mut writer = Stream::new(&mut wire, Ipv4Addr::LOCALHOST, port);
                    writer.write_frame(&bytes, None).await.unwrap();
                    let compressed = n > 1024 && (port == 3997 || port == 4000);
                    let expected = if compressed {
                        net_utils::compress_prepend_size(&bytes).unwrap()
                    } else {
                        bytes
                    };
                    assert_eq!(&wire[..4], &(expected.len() as u32).to_be_bytes());
                    assert_eq!(wire[4], u8::from(compressed));
                    assert_eq!(&wire[5..], expected);
                }
            }
        });
    }

    struct Stalled;
    impl AsyncWrite for Stalled {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }

    #[test]
    fn failed_write_charges_one_chunk_and_only_compressed_bodies_count() {
        run(async {
            let ip = Ipv4Addr::new(192, 0, 2, 5);
            let mut raw = Stream::new(Stalled, ip, 3999);
            let err = raw
                .write_frame(&vec![0; 4_000_000], Some(Duration::ZERO))
                .await
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                "lu::timeout tcp_chunk: deadline has elapsed"
            );
            assert_eq!(
                raw.totals(Out),
                Totals {
                    requested: 4_000_000,
                    raw: 0,
                    encoded: 0,
                    blocks: 0
                }
            );
            let mut wire = Vec::new();
            let mut compressed = Stream::new(&mut wire, ip, 4002);
            compressed.write_frame(&[0x41; 1025], None).await.unwrap();
            let stats = compressed.totals(Out);
            assert_eq!(stats.blocks, 1);
            assert_eq!(stats.raw, 1025);
            assert_eq!(stats.encoded + 5, stats.requested);
            drop(compressed);
            assert_eq!(wire[4], 1);
            assert_eq!(wire.len() as u64, stats.requested);
            let mut inbound = Stream::new(&wire[..], ip, 4002);
            assert_eq!(inbound.read_frame(1025, true).await.unwrap(), [0x41; 1025]);
            assert_eq!(inbound.totals(In), stats);
        });
    }
}
