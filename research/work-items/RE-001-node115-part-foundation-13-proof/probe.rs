use heartbeat_clock::{age_seconds, classify_at};
use node115_time_producer::{
    from_clock_read,
    heartbeat::{HeartbeatClass as C, HeartbeatError},
};
use std::io::{self, BufRead};

fn main() {
    let now = from_clock_read(0, 0).unwrap();
    let mut bad = now;
    bad.date.packed = 0;
    assert_eq!(
        classify_at(false, 2., -1., 1., false, now, bad),
        Ok(Some(C::Missing))
    );
    assert_eq!(
        classify_at(true, 2., -1., 1., false, now, bad),
        Err(HeartbeatError::DenominatorNotPositive)
    );
    assert_eq!(
        classify_at(true, 2., 1., 1., false, now, bad),
        Ok(Some(C::Ratio(2.)))
    );
    assert_eq!(classify_at(true, 2., 1., 1., true, now, bad), Ok(None));
    assert_eq!(classify_at(true, 1., 1., 1., false, bad, now), Ok(None));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut read = || {
            from_clock_read(
                fields.next().unwrap().parse().unwrap(),
                fields.next().unwrap().parse().unwrap(),
            )
            .unwrap()
        };
        let (now, row) = (read(), read());
        let age = age_seconds(now, row).unwrap();
        let result = classify_at(true, 2., 1., 1., true, now, row)
            .unwrap()
            .unwrap();
        if let C::Age(payload) = result {
            assert_eq!(age.to_bits(), payload.to_bits());
        }
        println!("{} {}", age.to_bits(), result.raw_tag());
    }
}
