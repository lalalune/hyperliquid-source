//! Stand-in for the logging entry reached through slot 0x64e0b18 (0x150b310).
#[derive(Default)]
pub struct LogFields(pub Option<&'static str>, pub u8, pub u8, pub u8, pub u8, pub u8, pub u8);

#[inline(never)]
#[track_caller]
pub fn report(fields: LogFields, message: std::fmt::Arguments<'_>) {
    std::hint::black_box((fields, message, std::panic::Location::caller()));
}
