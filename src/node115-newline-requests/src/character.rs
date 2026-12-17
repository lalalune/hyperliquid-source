#![cfg_attr(not(test), no_std)]

/// The two writer methods used by the character arm of the newline adapter.
#[derive(Debug, PartialEq, Eq)]
pub enum CharRequest {
    Indent(&'static [u8; 4]),
    Character(char),
}

/// Share the pending indentation flag with `write_lines`. The optional
/// indentation request normalizes failure to 1. The character request is
/// forwarded directly, including its return byte and any final flag edit.
pub fn write_char(
    value: char,
    flag: &mut u8,
    mut callback: impl FnMut(&mut u8, CharRequest) -> u8,
) -> u8 {
    if *flag != 0 && callback(flag, CharRequest::Indent(b"    ")) != 0 {
        return 1;
    }
    *flag = (value == '\n') as u8;
    callback(flag, CharRequest::Character(value))
}
