#![no_std]
use civil_stamp::Civil;
use epoch_fallback::Fields;
use iso_stamp::Iso;
use split_stamp::Split;
use week_stamp::Weeks;

/// Initialized little-endian snapshots with valid option tags and
/// weekday 0..=7. The caller supplies the effective offset separately.
#[unsafe(no_mangle)]
pub fn foundation_parsed_timestamp(out: &mut [u8; 12], record: &[u8; 168], offset: i32) {
    let word = |i: usize| u32::from_le_bytes(record[i..i + 4].try_into().unwrap());
    let field = |i: usize| (word(i) == 1).then(|| word(i + 4));
    let signed = |i| field(i).map(|v| v as i32);
    let split = |i: usize| Split {
        century: signed(i),
        suffix: signed(i + 8),
    };
    let epoch = (record[0] == 1).then(|| i64::from_le_bytes(record[8..16].try_into().unwrap()));
    let weeks = Weeks {
        sunday: field(72),
        monday: field(80),
        iso: Iso {
            year: signed(40),
            parts: split(48),
            week: field(88),
        },
    };
    let civil = Civil {
        month: field(64),
        day: field(104),
        weekday: (record[160] != 7).then_some(record[160]),
    };
    let fields = Fields {
        year: signed(16),
        ordinal: field(96),
        half: field(112),
        hour: field(120),
        minute: field(128),
        second: field(136),
        nanos: field(144),
    };
    parsed_stamp::store(out, weeks.convert(split(24), civil, fields, epoch, offset));
}
