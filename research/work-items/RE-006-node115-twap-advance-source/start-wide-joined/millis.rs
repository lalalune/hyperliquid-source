fn millis(Time(date, seconds, nanos): Time) -> u64 {
    use std::num::Wrapping as W;
    let mut y = W((date as i32) >> 13) - W(1);
    let mut adjustment = W(0);
    if y.0 < 0 {
        let cycles = W(1) + (-y / W(400));
        y += W(400) * cycles;
        adjustment -= W(146097) * cycles;
    }
    let ordinal = W(((date >> 4) & 511) as i32) + adjustment;
    let years = (W(1461) * y) >> 2;
    let century = y / W(100);
    let days = ordinal - century + years + (century >> 2) - W(719163);
    let sec = W(i64::from(days.0)) * W(86400) + W(i64::from(seconds));
    (W(i64::from(nanos / 1000000)) + sec * W(1000)).0.max(0) as u64
}
