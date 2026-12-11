use chrono::{NaiveDateTime, Timelike};
use node115_checkpoint_clock_text::parse_checkpoint_clock;

fn check(text: &str) -> bool {
    let reference = text.parse::<NaiveDateTime>().ok().map(|t| {
        (
            t.date().to_string(),
            t.num_seconds_from_midnight(),
            t.nanosecond(),
        )
    });
    let actual = parse_checkpoint_clock(text).and_then(|t| {
        let rendered = node115_checkpoint_clock_text::render_checkpoint_clock(
            t.date.packed as u32,
            t.seconds_of_day,
            t.nanoseconds,
        )?;
        Some((
            rendered.as_str().split_once('T')?.0.to_owned(),
            t.seconds_of_day,
            t.nanoseconds,
        ))
    });
    reference == actual
}

fn main() {
    let mut passed = 0;
    let mut total = 0;
    for mask in 0..32 {
        let number = |i: usize, n| {
            if mask & (1 << i) != 0 {
                format!("{n:02}")
            } else {
                format!("{n}")
            }
        };
        for sep in ["", " ", "\t", "\u{2003}"] {
            for sec in [5, 59, 60] {
                for tail in ["", ".00012", ".999999999", " .5", ".", "Z"] {
                    let text = format!(
                        "{sep}2024{sep}-{sep}{}{sep}-{sep}{}{sep}T{sep}{}{sep}:{sep}{}{sep}:{sep}{}{tail}{sep}",
                        number(0, 2),
                        number(1, 9),
                        number(2, 3),
                        number(3, 4),
                        number(4, sec)
                    );
                    passed += usize::from(check(&text));
                    total += 1;
                }
            }
        }
    }
    println!(
        "Chrono 0.4.45 and reconstructed date/second/nanosecond agree on {passed}/{total} inputs"
    );
    assert_eq!(passed, total);
}
