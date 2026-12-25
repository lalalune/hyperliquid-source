use node115_restart_delay::{ClockTime, Deadline, WaitPlan, first_wait};
use std::time::Duration;

fn time(seconds: i64, nanos: u32) -> ClockTime {
    ClockTime::new(seconds, nanos).unwrap()
}

#[test]
fn only_timer_paths_read_the_clock() {
    assert_eq!(
        first_wait(0, 30.0).deadline(|| unreachable!()),
        Deadline::Immediate
    );
    assert_eq!(
        first_wait(64, f64::INFINITY).deadline(|| unreachable!()),
        Deadline::DurationOutOfRange
    );
    let sample = time(17, 891);
    for (counter, cap, seconds) in [(1, 1.0 + f64::EPSILON, 17), (5, 30.0, 46)] {
        let mut once = Some(sample);
        assert_eq!(
            first_wait(counter, cap).deadline(|| once.take().unwrap()),
            Deadline::At(time(seconds, 891))
        );
        assert!(once.is_none());
    }
    assert_eq!(ClockTime::new(0, 1_000_000_000), None);
}

#[test]
fn carry_crosses_the_last_representable_second() {
    let wait = WaitPlan::Timer(Duration::from_nanos(1));
    assert_eq!(
        wait.deadline(|| time(i64::MAX - 1, 999_999_999)),
        Deadline::At(time(i64::MAX, 0))
    );
    assert_eq!(
        wait.deadline(|| time(i64::MAX, 999_999_999)),
        Deadline::InstantOverflow
    );
}

#[test]
fn large_convertible_delay_uses_new_sample_for_replacement() {
    let wait = first_wait(63, f64::INFINITY);
    let mut samples = [time(10, 34), time(11, 56)].into_iter();
    assert_eq!(
        wait.deadline(|| samples.next().unwrap()),
        Deadline::At(time(946_080_011, 56))
    );
    assert_eq!(samples.len(), 0);
}
