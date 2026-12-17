use stamp_writer::{Stamp, write_stamp};
use std::fmt::{self, Write};
struct Limit(String, usize);
impl Write for Limit {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.1 == 0 {
                panic!("continued after error")
            }
            self.1 -= 1;
            if self.1 == 0 {
                return Err(fmt::Error);
            }
            self.0.push(c);
        }
        Ok(())
    }
}
fn main() {
    let delta = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for i in 0..1024u32 {
        let mut out = String::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            date_writer::write_date(&(i << 3), &mut (&mut out as &mut dyn Write))
        }));
        if i >= 733 {
            assert!(result.is_err() && out.is_empty());
        } else {
            result.unwrap().unwrap();
            let md = i + delta[i as usize] as u32;
            assert_eq!(out, format!("0000-{:02}-{:02}", md >> 6, (md >> 1) & 31));
        }
    }
    std::panic::set_hook(hook);
    println!("733 target table results and 291 pre-write bounds failures passed");
    for (year, index, expected) in [
        (-1i32, 0, "-0001-00-00"),
        (0, 1, "0000-00-00"),
        (2024, 120, "2024-02-29"),
        (9999, 121, "9999-03-01"),
        (10000, 732, "+10000-12-31"),
        (-262144, 731, "-262144-12-31"),
        (262143, 2, "+262143-01-01"),
    ] {
        let mut stamp = Stamp {
            date: ((year as u32) << 13) | (index << 3) | 7,
            clock: [86399, 1_000_000_001],
        };
        let text = format!("{expected} 23:59:60.000000001");
        for limit in 0..=text.len() {
            let mut out = Limit(String::new(), limit + 1);
            let result = write_stamp(&stamp, &mut (&mut out as &mut dyn Write));
            assert_eq!(result.is_ok(), limit == text.len());
            assert_eq!(out.0, &text[..limit]);
        }
        stamp.clock = [360000, 0];
        let mut out = String::new();
        assert!(write_stamp(&stamp, &mut (&mut out as &mut dyn Write)).is_err());
        assert_eq!(out, format!("{expected} "));
        println!("{expected} all cutoffs and invalid-hour propagation passed");
    }
}
