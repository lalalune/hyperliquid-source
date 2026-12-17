use std::fmt::{self, Write};

const LIMIT: usize = 10_000;

struct Limited<'a, 'b> {
    out: &'a mut fmt::Formatter<'b>,
    left: usize,
}

impl Write for Limited<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut end = text.len().min(self.left);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.left -= end;
        self.out.write_str(&text[..end])
    }
}

/// Prints at most 10,000 bytes of a value, then `[...]`.
pub struct Short<T>(pub T);

macro_rules! short {
    ($($kind:ident $text:literal)*) => { $(
        impl<T: fmt::$kind> fmt::$kind for Short<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut out = Limited { out: f, left: LIMIT };
                write!(out, $text, self.0)?;
                if out.left == 0 {
                    out.out.write_str("[...]")
                } else {
                    Ok(())
                }
            }
        }
    )* };
}
short!(Display "{}" Debug "{:?}");


/// An error with a shortened message.
#[macro_export]
macro_rules! error {
    ($($text:tt)*) => {
        $crate::Error::msg(format!("{}", $crate::lu::Short(format_args!($($text)*))))
    };
}
