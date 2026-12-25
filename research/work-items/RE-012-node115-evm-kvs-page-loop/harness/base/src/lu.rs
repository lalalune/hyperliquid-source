use chrono::{
    format::{DelayedFormat, StrftimeItems},
    Utc,
};
use std::{
    fmt::{self, Write},
    sync::LazyLock,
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

/// Stand-in for the lazy value at 0x64f0190, which 0x15689d0 fills.
static PROGRAM: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

pub fn program() -> &'static str {
    PROGRAM.as_str()
}

pub fn now() -> DelayedFormat<StrftimeItems<'static>> {
    Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

#[macro_export]
macro_rules! warn {
    ($($text:tt)*) => {
        println!("{} WARN >>> {} @@ {}\n", $crate::lu::now(), $crate::lu::program(), $crate::lu::Short(format_args!($($text)*)))
    };
}

/// Options of the critical-message sink 0x150b310 (22 bytes, passed by reference).
#[derive(Default)]
#[repr(C)]
pub struct Fields(pub Option<&'static str>, pub u8, pub u8, pub u8, pub u8, pub u8, pub u8);

/// Stand-in for the critical-message sink 0x150b310.
#[inline(never)]
#[track_caller]
pub fn report(fields: &Fields, msg: fmt::Arguments<'_>) {
    let at = std::panic::Location::caller();
    if fields.1 == 0 {
        println!("{} CRIT >>> {} {msg}", now(), at);
    }
}

#[macro_export]
macro_rules! crit {
    ($msg:literal; $($f:ident),*) => {
        $crate::lu::report(&$crate::lu::Fields::default(), format_args!(
            concat!("{}", $(" @@ [", stringify!($f), ": {:?}]"),*),
            $crate::lu::Short(format_args!($msg)), $($crate::lu::Short(&$f)),*))
    };
}

#[macro_export]
macro_rules! warn_fields {
    ($msg:literal; $f0:expr $(, $f:expr)*) => {
        println!(concat!("{} WARN >>> {} @@ {} @@ [", stringify!($f0), ": {:?}]", $(" @ [", stringify!($f), ": {:?}]",)* "\n"),
            $crate::lu::now(), $crate::lu::program(), $crate::lu::Short(format_args!($msg)),
            $crate::lu::Short(&$f0), $($crate::lu::Short(&$f)),*)
    };
}

/// base/src/lu.rs:116: run blocking work on the tokio pool and name the task in a join failure.
pub async fn spawn_blocking<F, T>(f: F, name: &'static str) -> anyhow::Result<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| anyhow::anyhow!("Tokio spawn_blocking join: {name}: {e}"))
}
