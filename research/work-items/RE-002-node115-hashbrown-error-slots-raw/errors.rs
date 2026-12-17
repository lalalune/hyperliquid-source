#![crate_type = "lib"]

use std::error::Error;

macro_rules! project {
    ($name:ident, $ty:ty) => {
        #[inline(never)]
        pub fn $name(value: &$ty) -> &(dyn Error + Send + Sync + 'static) {
            value
        }
    };
}

project!(io, std::io::Error);
project!(format, std::fmt::Error);
project!(slice, std::array::TryFromSliceError);
project!(integer, std::num::TryFromIntError);
project!(parse_int, std::num::ParseIntError);
project!(parse_float, std::num::ParseFloatError);
project!(utf8, std::str::Utf8Error);
project!(owned_utf8, std::string::FromUtf8Error);
project!(utf16, std::string::FromUtf16Error);
project!(system_time, std::time::SystemTimeError);
project!(env, std::env::VarError);
project!(address, std::net::AddrParseError);
project!(bool_value, std::str::ParseBoolError);

#[inline(never)]
pub fn boxed(value: String) -> Box<dyn Error + Send + Sync> {
    value.into()
}

