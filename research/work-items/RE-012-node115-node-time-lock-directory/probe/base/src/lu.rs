use crate::{filler, opaque};
use std::{
    fmt::{self, Write},
    panic::Location,
};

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

/// 24 bytes, all zero here except the unused length. The meaning of the flags is not claimed.
#[derive(Default)]
pub struct Options {
    pub channel: Option<&'static str>,
    pub f0: bool,
    pub f1: bool,
    pub f2: bool,
    pub f3: bool,
    pub f4: bool,
    pub f5: bool,
}

/// Stand-in for 0x150b310.
#[inline(never)]
#[track_caller]
pub fn report(options: Options, text: fmt::Arguments) {
    let Options { channel, f0, f1, f2, f3, f4, f5 } = options;
    let text = format!("{text}{channel:?}{f0}{f1}{f2}{f3}{f4}{f5}{}", Location::caller());
    unsafe { opaque(text.as_ptr()) }
}

#[macro_export]
macro_rules! report {
    ($target:expr, $($text:tt)*) => {
        $crate::lu::report(
            $crate::lu::Options::default(),
            format_args!("{} @@ [target: {:?}]", $crate::lu::Short(format_args!($($text)*)), $crate::lu::Short($target)),
        )
    };
}

filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
