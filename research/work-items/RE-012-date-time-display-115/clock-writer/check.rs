use clock_writer::write_clock;
use std::fmt::{self, Write};

struct Sink(String, usize, usize);
impl Write for Sink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            self.write_char(c)?;
        }
        Ok(())
    }
    fn write_char(&mut self, c: char) -> fmt::Result {
        self.2 += 1;
        if self.2 > self.1 {
            return Err(fmt::Error);
        }
        self.0.push(c);
        Ok(())
    }
}
fn main() {
    for (s, n, text) in [
        (0, 0, "00:00:00"),
        (86399, 1_000_000_001, "23:59:60.000000001"),
        (359999, 999_000_000, "99:59:59.999"),
        (921600, 1_000, "00:00:00.000001"),
        (0, u32::MAX, "00:00:01.3294967295"),
        (0, 2_000_000_000, "00:00:01.1000"),
    ] {
        for limit in 0..=text.len() {
            let mut out = Sink(String::new(), limit, 0);
            let result = write_clock(&[s, n], &mut (&mut out as &mut dyn Write));
            assert_eq!(result.is_ok(), limit == text.len());
            assert_eq!(out.0, &text[..limit]);
            assert_eq!(out.2, (limit + 1).min(text.len()));
        }
        println!("{s} {n} {text} all prefix limits passed");
    }
    for h in 0..=u32::MAX / 3600 {
        let mut out = Sink(String::new(), 8, 0);
        let ok = write_clock(&[3600 * h, 0], &mut (&mut out as &mut dyn Write)).is_ok();
        assert_eq!(ok, h % 256 <= 99);
        assert_eq!(out.2, if ok { 8 } else { 0 });
    }
    println!("all {} hour quotients passed", u32::MAX / 3600 + 1);
}
