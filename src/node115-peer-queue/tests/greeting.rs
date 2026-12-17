use node115_owned_frame_send::Poll;
use node115_peer_queue::{attempt::Attempt, connect::registration::Socket};
use std::{
    io::{self, Write},
    task,
    time::Duration,
};

struct Block;
impl Write for Block {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}

#[test]
fn arm_once_and_expire_after_suspension() {
    let poll = Attempt::new([192, 0, 2, 12], [1, 0])
        .first_poll(10, 0)
        .unwrap();
    let ready = poll.complete(
        Socket {
            words: [1, 3, 7],
            fd: 45,
        }
        .poll(|_, _| (0, 0)),
        |_| 0,
    );
    let greeting = poll.greeting(ready).unwrap();
    let mut arms = 0;
    {
        let mut sender = greeting
            .sender(
                || Duration::from_secs(12),
                |index, deadline| {
                    arms += 1;
                    assert_eq!((index, deadline), (0, Duration::from_secs(32)));
                    let mut expired = false;
                    move || {
                        if std::mem::replace(&mut expired, true) {
                            task::Poll::Ready(())
                        } else {
                            task::Poll::Pending
                        }
                    }
                },
            )
            .unwrap();
        assert_eq!(sender.poll(&mut Block).unwrap(), Poll::Pending);
        assert!(!sender.is_released());
        assert_eq!(
            sender.poll(&mut Block).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(sender.is_released());
        assert_eq!(sender.charged(), 8);
    }
    assert_eq!(arms, 1);
    assert_eq!(poll.deadline, (70, 0));
    assert_eq!(greeting.socket.fd, 45);
}

#[test]
fn sender_refuses_a_nonzero_greeting_marker() {
    let poll = Attempt::new([192, 0, 2, 12], [1, 0])
        .first_poll(10, 0)
        .unwrap();
    let ready = poll.complete(
        Socket {
            words: [1, 3, 7],
            fd: 45,
        }
        .poll(|_, _| (0, 0)),
        |_| 0,
    );
    let mut greeting = poll.greeting(ready).unwrap();
    assert_eq!(greeting.payload, [1, 0, 0]);
    greeting.payload[2] = 1;
    let result = greeting.sender(|| Duration::ZERO, |_, _| || task::Poll::Pending);
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidInput));
}
