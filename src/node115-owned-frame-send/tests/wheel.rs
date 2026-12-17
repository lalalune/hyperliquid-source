use node115_owned_frame_send::{TimerWheel, WheelError, park_io, park_timer};
use std::time::Duration;

#[test]
fn wheel_cases() {
    for level in 0..6 {
        let width = 1u64 << (level * 6);
        for now in [
            0,
            1,
            width - 1,
            width,
            32 * width + 1,
            63 * width,
            64 * width + 1,
            u64::MAX - 65,
            u64::MAX,
        ] {
            for bits in [0, 1, 2, 3, 1 << 31, 1 << 63, (1 << 63) | 4, u64::MAX] {
                let mut occupied = [0; 6];
                occupied[level] = bits;
                let wheel = TimerWheel {
                    elapsed: now,
                    occupied,
                    ..Default::default()
                };
                let (index, slot, tick) = match wheel.next_expiration() {
                    Ok(Some(e)) => (e.level as i32, e.slot as i32, e.tick),
                    Ok(None) => (-1, -1, 0),
                    Err(WheelError::SlotOverflow) => (-2, -2, 0),
                    Err(WheelError::TickOverflow) => (-3, -3, 0),
                    Err(WheelError::TailWithoutHead) => unreachable!(),
                };
                println!("wheelrow {level} {now} {bits} {index} {slot} {tick}");
            }
        }
    }
}

#[test]
fn pending_and_level_precedence_into_wait() {
    let mut wheel = TimerWheel {
        elapsed: 64,
        occupied: [1, 2, 0, 0, 0, 0],
        ..Default::default()
    };
    let mut cache = 0;
    for (head, tail, due, ms) in [
        (false, false, 128, 64),
        (true, true, 64, 0),
        (true, false, 64, 0),
    ] {
        wheel.pending_head = head;
        wheel.pending_tail = tail;
        let e = wheel.next_expiration().unwrap().unwrap();
        assert_eq!((e.level, e.slot, e.tick), (0, 0, due));
        let now = park_timer(
            &mut cache,
            Some(e.tick),
            None,
            || Some(Duration::from_millis(64)),
            |timeout| {
                park_io(
                    timeout,
                    &mut false,
                    |actual| {
                        assert_eq!(actual, ms);
                        Ok(&[])
                    },
                    |_| unreachable!(),
                    |_, _| unreachable!(),
                    &[],
                    |_| unreachable!(),
                )
            },
        )
        .unwrap();
        assert_eq!((cache, now), (due, 64));
    }
    wheel.pending_head = false;
    wheel.pending_tail = true;
    assert_eq!(wheel.next_expiration(), Err(WheelError::TailWithoutHead));
    wheel.pending_tail = false;
    wheel.occupied[0] = 0;
    // Slot 1 at tick 64 is already current, so level 1 advances one revolution.
    assert_eq!(wheel.next_expiration().unwrap().unwrap().tick, 4160);
}
