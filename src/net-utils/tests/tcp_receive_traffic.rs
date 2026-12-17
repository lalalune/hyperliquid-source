use net_utils::{FramedTcpStream, TcpError, TrafficRecorder, read_frame};
use std::io::{Cursor, ErrorKind, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};

// Exercise the public adapter with a finite input. The unmetered reader
// should consume the same frame or preserve the same failure.
fn receive(wire: &[u8], limit: u64, expected: u64) -> Result<Vec<u8>, TcpError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, peer) = listener.accept().unwrap();
    sender.write_all(wire).unwrap();
    sender.shutdown(Shutdown::Write).unwrap();
    let mut stream = FramedTcpStream::new(socket, limit, limit).unwrap();
    let mut traffic = TrafficRecorder::new();
    let result = stream.recv_bytes(None, Some(&mut traffic));
    let plain = read_frame(&mut Cursor::new(wire), limit, limit).map(|(bytes, _)| bytes);
    assert_eq!(
        result.as_ref().map_err(ToString::to_string),
        plain.as_ref().map_err(ToString::to_string)
    );
    assert_eq!(traffic.total_in_bytes, expected);
    assert_eq!(traffic.in_bytes_by_ip[&peer.ip()], expected);
    assert_eq!(traffic.total_out_bytes, 0);
    assert!(traffic.out_bytes_by_ip.is_empty());
    result
}

#[test]
fn short_header_charges_five() {
    assert!(
        matches!(receive(&[0, 0], 2, 5), Err(TcpError::Read(e)) if e.kind() == ErrorKind::UnexpectedEof)
    );
}

#[test]
fn rejection_never_requests_the_body() {
    assert!(matches!(
        receive(&[0, 0, 0, 3, 0], 2, 5),
        Err(TcpError::OverLimit { .. })
    ));
}

#[test]
fn partial_chunk_excludes_the_unrequested_tail() {
    // 0x5ab56fa caps the first request at 4,000,000. One byte arrives.
    let mut wire = 4_000_001u32.to_be_bytes().to_vec();
    wire.extend([0, 42]);
    assert!(
        matches!(receive(&wire, 4_000_001, 4_000_005), Err(TcpError::Read(e)) if e.kind() == ErrorKind::UnexpectedEof)
    );
}

#[test]
fn failed_decode_keeps_the_body_charge() {
    assert!(matches!(
        receive(&[0, 0, 0, 2, 1, 0, 0], 2, 7),
        Err(TcpError::Lz4(_))
    ));
}

#[test]
fn admitted_frame_charges_each_span_once() {
    assert_eq!(receive(&[0, 0, 0, 2, 0, 7, 8], 2, 7).unwrap(), [7, 8]);
    assert!(receive(&[0; 5], 0, 5).unwrap().is_empty());
}
