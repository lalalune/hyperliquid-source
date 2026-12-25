#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::drain_credits;
use std::collections::VecDeque;

fn main() {
    for mode in 0..=255 {
        for n in [0, 1, 2, 3, 4, 29, 30, 37, 38, 39, 63] {
            for scenario in 0..6 {
                let mut rows = VecDeque::with_capacity(128);
                // Rotate a nonempty buffer to place its head near the end.
                rows.extend((0..128).map(|_| (0, 0)));
                rows.drain(..123);
                rows.truncate(2);
                rows.extend((1..=n).map(|i| {
                    let date = if scenario == 3 && i == 1 { 0 } else { 100 + i };
                    let value = if scenario == 0 { 0 } else { u64::from(i) };
                    (date, value)
                }));
                rows.drain(..2);
                assert_eq!(!rows.as_slices().1.is_empty(), n > 3);
                let mut pending = [0, 7, u64::MAX - 1, 1, 9, u64::MAX][scenario];
                let mut carries = 0;
                let mut date = (0, 0);
                let output = drain_credits(
                    901,
                    mode,
                    &mut pending,
                    &mut rows,
                    |d, offset| {
                        date = (d, offset);
                        scenario != 4
                    },
                    || carries += 1,
                );
                let (tag, value) = match output {
                    Err(_) => (2, 0),
                    Ok(None) => (0, 0),
                    Ok(Some((901, v))) => (1, v),
                    _ => unreachable!(),
                };
                println!(
                    "{mode} {n} {scenario} {tag} {value} {pending} {carries} {} {} {} {} {}",
                    date.0,
                    date.1,
                    rows.len(),
                    rows.front().map_or(0, |x| x.0),
                    rows.iter().map(|x| x.1).sum::<u64>()
                );
            }
        }
    }
}
