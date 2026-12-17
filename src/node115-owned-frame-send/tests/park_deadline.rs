use node115_owned_frame_send::{ParkFailure, park_io, park_timer};
use std::time::Duration as D;

#[test]
fn deadlines() {
    for due in [
        None,
        Some(0),
        Some(1),
        Some(999),
        Some(1000),
        Some(1001),
        Some(2000),
        Some(u64::MAX),
    ] {
        for elapsed in [
            None,
            Some(D::ZERO),
            Some(D::from_nanos(999999)),
            Some(D::from_millis(1)),
            Some(D::from_nanos(999999999)),
            Some(D::from_secs(1)),
            Some(D::MAX),
        ] {
            for cap in [
                None,
                Some(D::ZERO),
                Some(D::from_nanos(999999)),
                Some(D::from_nanos(1000000001)),
                Some(D::MAX),
            ] {
                let mut cache = 77;
                let mut samples = 0;
                let mut selected = None;
                let mut wait = -2;
                let tick = park_timer(
                    &mut cache,
                    due,
                    cap,
                    || {
                        samples += 1;
                        elapsed
                    },
                    |timeout| {
                        selected = timeout;
                        park_io(
                            timeout,
                            &mut false,
                            |ms| {
                                wait = ms;
                                Err(4)
                            },
                            |_| unreachable!(),
                            |_, _| unreachable!(),
                            &[],
                            |_| unreachable!(),
                        )
                    },
                )
                .unwrap();
                let ns = |v: Option<D>| v.map_or(-1, |d| d.as_nanos() as i128);
                println!(
                    "deadline {} {} {} {cache} {samples} {} {wait} {tick}",
                    due.map_or(-1, i128::from),
                    ns(elapsed),
                    ns(cap),
                    ns(selected)
                );
            }
        }
    }
}

#[test]
fn resample_after_signal_only_on_normal_return() {
    let mut cache = 0;
    let mut samples = [Some(D::from_secs(1)), Some(D::from_millis(1025))].into_iter();
    let mut consumed = false;
    let tick = park_timer(
        &mut cache,
        Some(1010),
        None,
        || samples.next().unwrap(),
        |timeout| {
            park_io(
                timeout,
                &mut true,
                |ms| {
                    assert_eq!(ms, 10);
                    Ok(&[])
                },
                |_| unreachable!(),
                |_, _| {
                    consumed = true;
                    Err(11)
                },
                &[],
                |_| unreachable!(),
            )
        },
    )
    .unwrap();
    assert!(consumed);
    assert_eq!((cache, tick), (1010, 1025));
    assert_eq!(
        park_timer(
            &mut cache,
            None,
            None,
            || panic!(),
            |_| Err(ParkFailure::Closed)
        ),
        Err(ParkFailure::Closed)
    );
    assert_eq!(cache, 0);
}
