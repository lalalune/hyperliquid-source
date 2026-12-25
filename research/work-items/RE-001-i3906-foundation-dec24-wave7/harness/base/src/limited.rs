use std::fmt::{self, Display, Formatter, Write};

/// Display adapter used by the #115 timestamp diagnostic at 0x1567a50.
pub struct LimitedDisplay<T>(pub T);

struct LimitedWriter<'a, 'b> {
    out: &'a mut Formatter<'b>,
    remaining: usize,
}

impl Write for LimitedWriter<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.remaining == 0 {
            return Ok(());
        }
        let (prefix, left) = if let Some(left) = self.remaining.checked_sub(text.len()) {
            (text, left)
        } else {
            let mut end = self.remaining;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            (&text[..end], 0)
        };
        self.remaining = left;
        self.out.write_str(prefix)
    }
}

impl<T: Display> Display for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter {
            out: f,
            remaining: 10_000,
        };
        write!(writer, "{}", self.0)?;
        if writer.remaining == 0 {
            writer.out.write_str("[...]")
        } else {
            Ok(())
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter {
            out: f,
            remaining: 10_000,
        };
        write!(writer, "{:?}", self.0)?;
        if writer.remaining == 0 {
            writer.out.write_str("[...]")
        } else {
            Ok(())
        }
    }
}


#[macro_export]
macro_rules! err {
    ($($t:tt)*) => {
        ::anyhow::Error::msg(format!("{}", $crate::limited::LimitedDisplay(format_args!($($t)*))))
    };
}
