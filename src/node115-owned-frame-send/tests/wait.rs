use node115_owned_frame_send::{WriteDriver, wait_epoll};
use std::{sync::atomic::Ordering::SeqCst, time::Duration};

#[test]
fn wait_boundaries() {
    for seconds in [0, 1, 2147483, 2147484, u64::MAX / 1000 + 1, u64::MAX] {
        for nanos in [
            0, 1, 999999, 1000000, 1000001, 646000000, 646000001, 647000000, 999000000, 999000001,
            999999999, 1000000000,
        ] {
            let timeout = (nanos < 1000000000).then(|| Duration::new(seconds, nanos));
            let mut ms = -2;
            let result = wait_epoll(
                timeout,
                &mut false,
                |arg| {
                    ms = arg;
                    Ok(&[])
                },
                |_| unreachable!(),
            );
            assert_eq!(result, Ok(()));
            println!("waitms {seconds} {nanos} {ms}");
        }
    }
}

#[test]
fn one_wait_only() {
    let driver = WriteDriver::default();
    let mut records = [[0u8; 12]; 2];
    records[0][4] = 1;
    records[1][4] = 2;
    records[1][0] = 4;
    for errno in [1, 3, 4, 5, 11, 22, 0] {
        let mut signal = false;
        let result = wait_epoll(
            None,
            &mut signal,
            |ms| {
                assert_eq!(ms, -1);
                if errno == 0 { Ok(&records) } else { Err(errno) }
            },
            |id| {
                assert_eq!(id, 2);
                &driver
            },
        );
        let word = driver.shared.load(SeqCst);
        println!(
            "waitret {errno} {} {} {word}",
            result.err().unwrap_or(0),
            u8::from(signal)
        );
        assert_eq!(signal, errno == 0);
        assert_eq!(word != 0, signal);
        assert_eq!(result.is_ok(), matches!(errno, 0 | 4));
    }
}
