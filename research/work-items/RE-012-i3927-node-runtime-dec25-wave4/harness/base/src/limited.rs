//! Text cut at 10,000 bytes.
use std::fmt::{self, Debug, Display, Formatter, Write};

pub struct Limited<T>(pub T);
struct Writer<'a, 'b> {
    out: &'a mut Formatter<'b>,
    left: usize,
}
impl Write for Writer<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.left == 0 {
            return Ok(());
        }
        let mut end = self.left.min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.left = if end < text.len() { 0 } else { self.left - end };
        self.out.write_str(&text[..end])
    }
}
impl<T: Debug> Debug for Limited<T> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let mut writer = Writer { out: f, left: 10_000 };
        write!(writer, "{:?}", self.0)?;
        if writer.left == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}
impl<T: Display> Display for Limited<T> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let mut writer = Writer { out: f, left: 10_000 };
        write!(writer, "{}", self.0)?;
        if writer.left == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}
