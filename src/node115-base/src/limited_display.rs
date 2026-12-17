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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_budget_applies_across_writes_and_marks_exact_exhaustion() {
        let prefix = "a".repeat(9_999);
        assert_eq!(format!("{}", LimitedDisplay(&prefix)), prefix);
        assert_eq!(
            format!("{}", LimitedDisplay(format_args!("{prefix}x"))),
            format!("{prefix}x[...]")
        );
        assert_eq!(
            format!("{}", LimitedDisplay(format_args!("{prefix}éx"))),
            format!("{prefix}[...]")
        );

        let prefix = "a".repeat(9_996);
        assert_eq!(
            format!("{}", LimitedDisplay(format_args!("{prefix}🦀after"))),
            format!("{prefix}🦀[...]")
        );
    }

    #[test]
    fn propagates_output_and_suffix_write_errors() {
        struct Reject<'a>(&'a str);
        impl Write for Reject<'_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                if s == self.0 {
                    Err(fmt::Error)
                } else {
                    Ok(())
                }
            }
        }

        assert!(write!(Reject("input"), "{}", LimitedDisplay("input")).is_err());
        assert!(write!(Reject("[...]"), "{}", LimitedDisplay("a".repeat(10_000))).is_err());
    }
}
