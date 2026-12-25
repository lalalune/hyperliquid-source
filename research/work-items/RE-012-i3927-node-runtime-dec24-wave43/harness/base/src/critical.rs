use std::{fmt::Arguments, hint::black_box, panic::Location};

/// 24 bytes, all zero except the unset second word at the calls in node #115 0x5a69e60. The meaning of the fields is not claimed.
#[derive(Default)]
pub struct Options {
    pub channel: Option<&'static str>,
    pub flags: Flags,
}

/// The default is stored as a unit, through the address of this part.
#[derive(Default)]
pub struct Flags {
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
    unsafe { crate::opaque((&raw const options).cast()) };
    black_box((options, text.to_string(), Location::caller()));
}

/// Reports a message about a target, both shortened.
#[macro_export]
macro_rules! report {
    ($target:expr, $($text:tt)*) => {
        $crate::critical::report(
            $crate::critical::Options::default(),
            format_args!("{} @@ [target: {:?}]", $crate::lu::Short(format_args!($($text)*)), $crate::lu::Short($target)),
        )
    };
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
