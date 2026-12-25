use std::{fmt::Arguments, hint::black_box, panic::Location};

/// 24 bytes, all zero at the call of node #115 0x5961a30. The meaning of the fields is not claimed.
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

/// Reports a message, shortened like an error.
#[macro_export]
macro_rules! critical {
    ($($text:tt)*) => {
        $crate::critical::report(
            $crate::critical::Options::default(),
            format_args!("{}", $crate::lu::Short(format_args!($($text)*))),
        )
    };
}
