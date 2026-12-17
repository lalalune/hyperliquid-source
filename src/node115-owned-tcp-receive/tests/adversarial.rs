//! Adversarial #3911 boundary tests for node115-owned-tcp-receive.

use node115_owned_tcp_receive::{Event, InitError, Outcome, Receiver};
use node115_tcp_frame_plan::Header;

#[test]
fn over_limit_header_rejected_at_construction() {
    let header = Header {
        payload_len: 101,
        flag: 1,
    };
    assert_eq!(Receiver::new(header, 100).err(), Some(InitError::OverLimit));
}

#[test]
fn zero_length_frame_completes_immediately_then_returns_finished() {
    let mut rx = Receiver::new(Header { payload_len: 0, flag: 1 }, 0).unwrap();
    assert!(rx.is_live());
    assert_eq!(
        rx.step::<()>(Event::Pending),
        Outcome::Complete {
            payload: vec![],
            decompress_after_read: true,
        }
    );
    assert!(!rx.is_live());
    assert_eq!(rx.step::<()>(Event::Bytes(b"x")), Outcome::Finished);
}

#[test]
fn timeout_requires_prior_pending_and_releases_buffer_on_both_paths() {
    // Timeout without prior Pending -> InvalidHostInput + buffer dropped
    let mut rx1 = Receiver::new(Header { payload_len: 4, flag: 0 }, 16).unwrap();
    assert_eq!(rx1.step::<()>(Event::Timeout), Outcome::InvalidHostInput);
    assert!(!rx1.is_live());
    assert_eq!(rx1.step::<()>(Event::Pending), Outcome::Finished);

    // Pending then Timeout -> Timeout + buffer dropped
    let mut rx2 = Receiver::new(Header { payload_len: 4, flag: 0 }, 16).unwrap();
    assert_eq!(rx2.step::<()>(Event::Pending), Outcome::Pending);
    assert_eq!(rx2.step::<()>(Event::Timeout), Outcome::Timeout);
    assert!(!rx2.is_live());
    assert_eq!(rx2.step::<()>(Event::Bytes(b"a")), Outcome::Finished);
}

#[test]
fn oversize_chunk_eof_and_host_error_release_buffer_cleanly() {
    // Oversize Bytes (> chunk_remaining) -> InvalidHostInput
    let mut rx_over = Receiver::new(Header { payload_len: 3, flag: 0 }, 16).unwrap();
    assert_eq!(rx_over.step::<()>(Event::Bytes(b"abcd")), Outcome::InvalidHostInput);
    assert!(!rx_over.is_live());

    // Empty Bytes (EOF) mid-payload -> Eof
    let mut rx_eof = Receiver::new(Header { payload_len: 4, flag: 0 }, 16).unwrap();
    assert_eq!(rx_eof.step::<()>(Event::Bytes(b"ab")), Outcome::Progress);
    assert_eq!(rx_eof.chunk_filled(), 2);
    assert_eq!(rx_eof.chunk_remaining(), 2);
    assert_eq!(rx_eof.step::<()>(Event::Bytes(b"")), Outcome::Eof);
    assert!(!rx_eof.is_live());

    // Host Error -> Error(e) + terminal Finished
    let mut rx_err = Receiver::new(Header { payload_len: 4, flag: 0 }, 16).unwrap();
    assert_eq!(rx_err.step(Event::Error("reset")), Outcome::Error("reset"));
    assert!(!rx_err.is_live());
    assert_eq!(rx_err.step(Event::Error("again")), Outcome::Finished);
}
