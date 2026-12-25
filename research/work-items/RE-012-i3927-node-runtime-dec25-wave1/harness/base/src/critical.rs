use std::{fmt::Arguments, hint::black_box, panic::Location};

/// 24 bytes, all zero at the calls seen here. The meaning of the fields is not claimed.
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
pub fn report(options: Options, text: Arguments<'_>) {
    crate::work((&raw const options).cast());
    black_box((options, text.to_string(), Location::caller()));
}

/// Reports a message, shortened, with an optional named value.
#[macro_export]
macro_rules! critical {
    ($text:literal; $name:ident: $value:expr) => {
        $crate::critical::report(
            $crate::critical::Options::default(),
            format_args!(
                concat!("{} @@ [", stringify!($name), ": {}]"),
                $crate::lu::Short(format_args!($text)),
                $crate::lu::Short(&$value)
            ),
        )
    };
    ($($text:tt)*) => {
        $crate::critical::report(
            $crate::critical::Options::default(),
            format_args!("{}", $crate::lu::Short(format_args!($($text)*))),
        )
    };
}
