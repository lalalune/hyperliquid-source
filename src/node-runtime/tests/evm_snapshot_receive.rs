use std::io::Write;
use std::net::TcpStream;
use std::net::{Ipv4Addr, SocketAddr};
use std::thread;
use std::time::Duration;

use net_utils::{EvmKvsMsg, FramedTcpStream, TcpListener};
use node_runtime::{NodeError, recv_evm_kvs_pages, recv_evm_kvs_stream};

#[test]
fn an_empty_batch_is_an_error_even_if_done_follows() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let sender = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.send_bincode(EvmKvsMsg::Batch(vec![])).unwrap();
        let _ = stream.send_bincode(EvmKvsMsg::Done);
    });
    let result = recv_evm_kvs_stream(addr);
    sender.join().unwrap();
    assert_eq!(result, Err(NodeError::EvmKvsRead("empty kv batch".into())));
}

fn sockets() -> (TcpStream, FramedTcpStream) {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (incoming, _) = listener.accept().unwrap();
    incoming
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    peer.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let stream = FramedTcpStream::new(incoming, 11_000_000, 11_000_000).unwrap();
    (peer, stream)
}

fn frame(peer: &mut TcpStream, bytes: &[u8]) {
    peer.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
    peer.write_all(&[0]).unwrap();
    peer.write_all(bytes).unwrap();
}

#[test]
fn snapshot_submits_ordered_batches_then_yields_the_same_stream() {
    let (mut peer, mut stream) = sockets();
    frame(&mut peer, &[0, 2, 1, b'x', 1, 1, 1, b'x', 1, 2]);
    frame(&mut peer, &[0, 1, 0, 0]);
    frame(&mut peer, &[1]);
    frame(&mut peer, &[42]);
    let mut pages = Vec::new();
    let bytes = recv_evm_kvs_pages(&mut stream, |rows| {
        pages.push(
            rows.into_iter()
                .map(|(k, v)| (k.0, v.0))
                .collect::<Vec<_>>(),
        );
        Ok(())
    });
    assert_eq!(bytes, Ok(34 + 34 + 32));
    assert_eq!(
        pages,
        [
            vec![(vec![b'x'], vec![1]), (vec![b'x'], vec![2])],
            vec![(vec![], vec![])],
        ]
    );
    assert_eq!(stream.recv_bytes(None, None).unwrap(), [42]);
}

#[test]
fn failed_submission_stops_before_the_next_frame() {
    let (mut peer, mut stream) = sockets();
    frame(&mut peer, &[0, 1, 0, 0]);
    frame(&mut peer, &[1]);
    let err = recv_evm_kvs_pages(&mut stream, |_| Err("storage".into())).unwrap_err();
    assert_eq!(err, NodeError::EvmKvsRead("storage".into()));
    assert_eq!(stream.recv_bytes(None, None).unwrap(), [1]);
}

#[test]
fn corrupt_or_incomplete_next_frame_leaves_only_the_prior_batch_submitted() {
    for bad in [Some(&[0, 0][..]), Some(&[2]), Some(&[0, 2, 0, 0, 1]), None] {
        let (mut peer, mut stream) = sockets();
        frame(&mut peer, &[0, 1, 1, 7, 0]);
        if let Some(bad) = bad {
            frame(&mut peer, bad);
        }
        drop(peer);
        let mut calls = 0;
        let result = recv_evm_kvs_pages(&mut stream, |batch| {
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].0.0, [7]);
            calls += 1;
            Ok(())
        });
        assert!(matches!(result, Err(NodeError::EvmKvsRead(_))));
        assert_eq!(calls, 1);
    }
}

#[test]
fn wire_limit_applies_before_reading_payload_and_accepts_equality() {
    let (mut peer, mut stream) = sockets();
    peer.write_all(&4_000_001u32.to_be_bytes()).unwrap();
    peer.write_all(&[0]).unwrap();
    assert_eq!(
        recv_evm_kvs_pages(&mut stream, |_| panic!()),
        Err(NodeError::EvmKvsRead(
            "tcp::read_bytes over limit @@ [len: 4000001] @ [max_len: 4000000]".into()
        ))
    );

    let (mut peer, mut stream) = sockets();
    let writer = thread::spawn(move || {
        // This caller takes only the decoded prefix at 0x26ffa81..0x26ffb03.
        let mut done = vec![0; 4_000_000];
        done[0] = 1;
        frame(&mut peer, &done);
    });
    assert_eq!(recv_evm_kvs_pages(&mut stream, |_| panic!()), Ok(0));
    writer.join().unwrap();
}

#[test]
fn decoded_length_budget_is_independent_of_the_wire_and_sender_limits() {
    // Tag, count and two byte-string lengths cost 4+8+8+8 even with
    // one-byte integer encodings. Both frames fit under the wire limit.
    for n in [3_999_972u32, 3_999_973] {
        let (mut peer, mut stream) = sockets();
        let writer = thread::spawn(move || {
            let mut data = vec![0, 1, 0, 252];
            data.extend(n.to_le_bytes());
            data.resize(data.len() + n as usize, 1);
            frame(&mut peer, &data);
            if n == 3_999_972 {
                frame(&mut peer, &[1]);
            }
        });
        let result = recv_evm_kvs_pages(&mut stream, |batch| {
            assert_eq!(n, 3_999_972);
            assert_eq!(batch[0].1.0.len(), n as usize);
            Ok(())
        });
        writer.join().unwrap();
        if n == 3_999_972 {
            assert_eq!(result, Ok(4_000_004));
        } else {
            assert!(matches!(result, Err(NodeError::EvmKvsRead(s)) if s.contains("LimitExceeded")));
        }
    }
}

#[test]
fn compressed_size_is_checked_before_processing_the_block() {
    // Tiny LZ4 block, one literal Done. Its declared output capacity
    // alone distinguishes the two branches at 0x477f8fc.
    for size in [4_000_000u32, 4_000_001] {
        let (mut peer, mut stream) = sockets();
        peer.write_all(&[0, 0, 0, 6, 1]).unwrap();
        peer.write_all(&size.to_le_bytes()).unwrap();
        peer.write_all(&[0x10, 1]).unwrap();
        let result = recv_evm_kvs_pages(&mut stream, |_| panic!());
        if size == 4_000_000 {
            assert_eq!(result, Ok(0));
        } else {
            assert!(matches!(result, Err(NodeError::EvmKvsRead(s)) if s.contains("Limit")));
        }
    }
}
