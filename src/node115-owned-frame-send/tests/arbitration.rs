use node115_owned_frame_send::{FrameSender, Poll};
use std::io::{self, ErrorKind, Write};
use std::task::Poll::{Pending, Ready};

struct Output(Vec<io::Result<usize>>);
impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.0.remove(0)?;
        assert!(count <= bytes.len());
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}

#[test]
fn ready_success_zero_and_error_win_even_if_expired() {
    for (last, expected) in [
        (Ok(4), Ok(Poll::Complete)),
        (Ok(0), Err(ErrorKind::WriteZero)),
        (
            Err(ErrorKind::BrokenPipe.into()),
            Err(ErrorKind::BrokenPipe),
        ),
    ] {
        let mut sender = FrameSender::new(&[1], 0).unwrap();
        let mut output = Output(vec![Ok(2), last]);
        let result = sender.poll_with_deadline(&mut output, |_| panic!("timer polled"));
        assert_eq!(result.map_err(|e| e.kind()), expected);
        assert!(sender.is_released());
        assert!(output.0.is_empty());
    }
}

#[test]
fn second_chunk_suspends_then_expires_once() {
    let mut sender =
        FrameSender::from_selected(std::borrow::Cow::Owned(vec![1; 4_000_000])).unwrap();
    let block = || Err(ErrorKind::WouldBlock.into());
    let mut output = Output(vec![Ok(4_000_000), Ok(2), block(), block()]);
    let mut calls = vec![];
    let mut deadline = |index| {
        calls.push(index);
        if calls.len() == 1 { Pending } else { Ready(()) }
    };
    assert_eq!(
        sender
            .poll_with_deadline(&mut output, &mut deadline)
            .unwrap(),
        Poll::Pending
    );
    assert!(!sender.is_released());
    assert_eq!(sender.charged(), 4_000_005);
    let err = sender
        .poll_with_deadline(&mut output, deadline)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert_eq!(calls, [1, 1]);
    assert_eq!(sender.charged(), 4_000_005);
    assert!(sender.is_released());
    assert_eq!(
        sender.poll(&mut output).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}
