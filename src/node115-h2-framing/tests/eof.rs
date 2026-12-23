#[path = "../src/eof.rs"]
mod eof;
use eof::{BufferedEof, Event};
use node115_h2_framing::{decode, h2_limits, State, Status};

const LIMIT: u64 = 16384;

#[test]
fn every_cut_of_one_byte_payload() {
    let wire = [0, 0, 1, 0, 0, 0, 0, 0, 1, 42];
    let config = h2_limits(LIMIT).unwrap().0;
    for cut in 0..wire.len() {
        let prefix = &wire[..cut];
        let prior = decode(config, State::Head, prefix);
        assert_eq!(prior.status, Status::NeedMore);
        assert_eq!(prior.consumed, 0);
        let mut eof = BufferedEof::new(LIMIT, prior.state).unwrap();
        let (event, decision) = eof.step(prefix);
        assert_eq!(decision.unwrap().consumed, 0);
        if cut == 0 {
            assert_eq!(event, Event::End);
        } else {
            assert_eq!(event, Event::BytesRemaining);
            assert_eq!(eof.step(prefix), (Event::End, None));
        }
        let mut completed = BufferedEof::new(LIMIT, prior.state).unwrap();
        let (event, decision) = completed.step(&wire);
        assert_eq!(event, Event::Frame);
        assert_eq!(decision.unwrap().consumed, 10);
        assert_eq!(completed.step(&[]).0, Event::End);
    }
}

#[test]
fn complete_frame_precedes_truncated_tail() {
    let mut eof = BufferedEof::new(LIMIT, State::Head).unwrap();
    let bytes = [0; 10];
    let (event, decision) = eof.step(&bytes);
    assert_eq!(event, Event::Frame);
    let tail = &bytes[decision.unwrap().consumed as usize..];
    assert_eq!(tail.len(), 1);
    assert_eq!(eof.step(tail).0, Event::BytesRemaining);
    assert_eq!(eof.step(tail), (Event::End, None));
}

#[test]
fn limit_plus_one_preempts_eof_diagnostic() {
    let mut eof = BufferedEof::new(LIMIT, State::Head).unwrap();
    let wire = [0, 0x40, 1];
    let (event, decision) = eof.step(&wire);
    assert_eq!(event, Event::DecodeError);
    assert_eq!(decision.unwrap().status, Status::TooLong);
    assert_eq!(eof.step(&wire), (Event::End, None));
    let mut exact = BufferedEof::new(LIMIT, State::Head).unwrap();
    assert_eq!(exact.step(&[0, 0x40, 0]).0, Event::BytesRemaining);
}
