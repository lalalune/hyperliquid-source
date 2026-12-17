use net_utils::{BoundedChannel, ChannelError};
use std::{thread, time::Duration};

#[test]
fn unrepresentable_deadline_still_observes_send_and_close() {
    for send in [true, false] {
        let channel = BoundedChannel::new("deadline", 1);
        let receiver = channel.clone();
        let wait = thread::spawn(move || receiver.recv_timeout(Duration::MAX));
        if send {
            channel.try_send(42).unwrap();
        }
        channel.close();
        let expected = if send {
            Ok(42)
        } else {
            Err(ChannelError::Closed)
        };
        assert_eq!(wait.join().unwrap(), expected);
        assert_eq!(
            channel.recv_timeout(Duration::ZERO),
            Err(ChannelError::Closed)
        );
        assert_eq!(channel.stats(), if send { (1, 1, 0) } else { (0, 0, 0) });
    }
}

#[test]
fn pending_items_precede_timeout_and_closure() {
    let queue = BoundedChannel::new("drain", 1);
    assert_eq!(queue.recv_timeout(Duration::ZERO), Err(ChannelError::Empty));
    assert_eq!(
        queue.recv_timeout(Duration::from_millis(1)),
        Err(ChannelError::Empty)
    );
    queue.try_send(1).unwrap();
    queue.close();
    assert_eq!(queue.recv_timeout(Duration::ZERO), Ok(1));
    assert_eq!(queue.recv_timeout(Duration::MAX), Err(ChannelError::Closed));
    assert_eq!(queue.stats(), (1, 1, 0));
}
