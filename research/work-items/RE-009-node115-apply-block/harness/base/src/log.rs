//! Log line and clock helpers, as other packets of this repository know them. MIT.
use std::fmt::{self, Debug, Display, Formatter, Write};
use std::sync::LazyLock;
use std::time::Instant;

pub use chrono::format::{DelayedFormat, StrftimeItems};

/// The node starts it with 0x15689d0, see RE-009-node115-abci-program-label.
static PROGRAM: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

pub fn program() -> &'static str {
    PROGRAM.as_str()
}

pub fn now() -> DelayedFormat<StrftimeItems<'static>> {
    chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

pub fn elapsed(start: Instant) -> f64 {
    let seconds = Instant::now().duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

/// As in src/node115-base: at most 10,000 bytes of a displayed value.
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
        let mut writer = LimitedWriter { out: f, remaining: 10_000 };
        write!(writer, "{}", self.0)?;
        if writer.remaining == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}

impl<T: Debug> Debug for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter { out: f, remaining: 10_000 };
        write!(writer, "{:?}", self.0)?;
        if writer.remaining == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}

/// A warning with the values of variables.
#[macro_export]
macro_rules! warn_heights {
    ($heights:expr, $($t:tt)*) => {
        println!(
            "{} WARN >>> {} @@ {} @@ [heights: {:?}]\n",
            $crate::log::now(), $crate::log::program(), $crate::log::LimitedDisplay(format_args!($($t)*)), $crate::log::LimitedDisplay(&$heights)
        )
    };
}
