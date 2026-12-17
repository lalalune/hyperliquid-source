#![no_std]
extern crate alloc;
use alloc::string::String;

/// Display strings from the Chrono 0.4.38 dependency (MIT/Apache-2.0,
/// src/node115-base/vendor/chrono-0.4.38/src/format/mod.rs).
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind {
    Range,
    Impossible,
    Missing,
    Invalid,
    Short,
    Trailing,
    Format,
}

impl Kind {
    pub const ALL: [Self; 7] = [
        Self::Range,
        Self::Impossible,
        Self::Missing,
        Self::Invalid,
        Self::Short,
        Self::Trailing,
        Self::Format,
    ];
    pub fn message(self) -> String {
        let text = match self {
            Self::Range => "input is out of range",
            Self::Impossible => "no possible date and time matching input",
            Self::Missing => "input is not enough for unique date and time",
            Self::Invalid => "input contains invalid characters",
            Self::Short => "premature end of input",
            Self::Trailing => "trailing input",
            Self::Format => "bad or unsupported format string",
        };
        String::from(text)
    }
}

/// 0x14a96c0. Keep the allocation in safe Rust. The address word in
/// the snapshot is observational and expires with the returned owner.
#[unsafe(no_mangle)]
pub fn foundation_parse_message(out: &mut [u8; 32], kind: Kind) -> String {
    let message = kind.message();
    out[8..16].copy_from_slice(&message.capacity().to_le_bytes());
    out[16..24].copy_from_slice(&message.as_ptr().addr().to_le_bytes());
    out[24..].copy_from_slice(&message.len().to_le_bytes());
    out[0] = 6;
    message
}

/// 0x1571050. Success overwrites only the tag and three stamp words.
#[unsafe(no_mangle)]
pub fn foundation_tagged_text(out: &mut [u8; 32], text: &str) -> Option<String> {
    match fixed_items::parse(text) {
        Ok(stamp) => {
            out[4..16].copy_from_slice(&stamp);
            out[0] = 9;
            None
        }
        Err(k) => Some(foundation_parse_message(out, Kind::ALL[k as usize])),
    }
}
