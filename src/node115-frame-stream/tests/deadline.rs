use node115_frame_stream::{Deadline, FrameError, FrameReader, Status};

#[test]
fn optional_header_and_ready_precedence() {
    let mut plain = FrameReader::new(2);
    assert_eq!(
        plain.feed_with_timer(&[0; 3], |_| panic!()).status,
        Status::Pending
    );
    for expired in [true, false] {
        let mut reader = FrameReader::with_header_timer(2);
        let mut polls = Vec::new();
        let first = reader.feed_with_timer(&[0; 3], |d| {
            polls.push((d, d.seconds()));
            expired
        });
        assert_eq!(polls, [(Deadline::Header, 40)]);
        assert_eq!(first.consumed, 3);
        assert_eq!(reader.requested_bytes(), 5);
        if expired {
            assert_eq!(
                first.status,
                Status::Failed(FrameError::Timeout(Deadline::Header))
            );
            assert_eq!(
                reader.eof().status,
                Status::Failed(FrameError::AlreadyTerminal)
            );
        } else {
            assert_eq!(first.status, Status::Pending);
            let last = reader.feed_with_timer(&[2, 0, b'a', b'a'], |_| panic!("ready"));
            assert_eq!(last.status, Status::Complete(b"aa".to_vec()));
            assert_eq!(reader.requested_bytes(), 7);
        }
    }
}

#[test]
fn same_body_deadline_after_progress() {
    let mut reader = FrameReader::with_header_timer(2);
    let mut polls = Vec::new();
    let deadline = Deadline::Body { end: 2 };
    for (data, expired) in [(&[0, 0, 0, 2, 0][..], false), (&b"a"[..], true)] {
        let result = reader.feed_with_timer(data, |d| {
            polls.push(d);
            expired
        });
        assert_eq!(reader.requested_bytes(), 7);
        assert_eq!(result.consumed, data.len());
        assert_eq!(
            result.status,
            if expired {
                Status::Failed(FrameError::Timeout(deadline))
            } else {
                Status::Pending
            }
        );
    }
    assert_eq!(polls, [deadline, deadline]);
    assert_eq!(
        reader.feed(b"a").status,
        Status::Failed(FrameError::AlreadyTerminal)
    );
    let mut reader = FrameReader::new(2);
    let first = reader.feed_with_timer(&[0, 0, 0, 2, 0, b'a'], |d| {
        assert_eq!(d, deadline);
        false
    });
    assert_eq!(first.status, Status::Pending);
    assert_eq!(
        reader.feed_with_timer(b"a", |_| panic!()).status,
        Status::Complete(b"aa".to_vec())
    );
}

#[test]
fn fresh_timer_for_single_byte_tail() {
    let mut input = 4_000_001u32.to_be_bytes().to_vec();
    input.push(0);
    input.resize(4_000_004, b'a');
    for expired in [false, true] {
        let mut reader = FrameReader::with_header_timer(4_000_001);
        let mut polls = Vec::new();
        let first = reader.feed_with_timer(&input, |d| {
            polls.push((d, d.seconds()));
            false
        });
        assert_eq!(first.status, Status::Pending);
        assert_eq!(reader.requested_bytes(), 4_000_005);
        let tail = Deadline::Body { end: 4_000_001 };
        let second = reader.feed_with_timer(b"a", |d| {
            polls.push((d, d.seconds()));
            expired
        });
        assert_eq!(second.consumed, 1);
        assert_eq!(reader.requested_bytes(), 4_000_006);
        assert_eq!(polls, [(Deadline::Body { end: 4_000_000 }, 20), (tail, 20)]);
        if expired {
            assert_eq!(second.status, Status::Failed(FrameError::Timeout(tail)));
        } else {
            assert_eq!(second.status, Status::Pending);
            let last = reader.feed_with_timer(b"a", |_| panic!("complete"));
            assert_eq!(last.status, Status::Complete(vec![b'a'; 4_000_001]));
        }
    }
}
