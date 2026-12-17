#![no_std]

/// Decimal run at a UTF-8 boundary. A sign frees the year width limit.
fn digits(text: &mut &str, width: usize) -> Result<i64, u8> {
    let n = text
        .bytes()
        .take(width)
        .take_while(u8::is_ascii_digit)
        .count();
    if n == 0 {
        return Err(if text.is_empty() { 4 } else { 3 });
    }
    let value = text[..n].parse().map_err(|_| 0u8)?;
    *text = &text[n..];
    Ok(value)
}

/// The fixed item slice at 0x6405668. Build an initialized record for
/// the timestamp resolver. Discard the local scratch on lexical errors.
pub fn parse(mut text: &str) -> Result<[u8; 12], u8> {
    let mut record = [0; 168];
    record[160] = 7;
    let mut set = |at: usize, value: u32| {
        record[at] = 1;
        record[at + 4..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    text = text.trim_start();
    let year = match text.as_bytes().first() {
        Some(b'+' | b'-') => {
            let neg = text.starts_with('-');
            text = &text[1..];
            let n = digits(&mut text, usize::MAX)?;
            if neg { -n } else { n }
        }
        _ => digits(&mut text, 4)?,
    };
    set(16, i32::try_from(year).map_err(|_| 0u8)? as u32);
    for (sep, at, min, max) in [
        ('-', 64, 1, 12),
        ('-', 104, 1, 31),
        ('T', 112, 0, 23),
        (':', 128, 0, 59),
        (':', 136, 0, 60),
    ] {
        text = text.trim_start();
        text = text
            .strip_prefix(sep)
            .ok_or(if text.is_empty() { 4u8 } else { 3 })?
            .trim_start();
        let n = digits(&mut text, 2)? as u32;
        if !(min..=max).contains(&n) {
            return Err(0);
        }
        if at == 112 {
            set(at, n / 12);
            set(at + 8, n % 12);
        } else {
            set(at, n);
        }
    }
    if let Some(rest) = text.strip_prefix('.') {
        text = rest;
        let n = digits(&mut text, 9)? as u32;
        set(144, n * 10u32.pow(9 - (rest.len() - text.len()) as u32));
        text = text.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    if !text.trim_start().is_empty() {
        return Err(5);
    }
    let mut stamp = [0; 12];
    parsed_record::foundation_parsed_timestamp(&mut stamp, &record, 0);
    if stamp[..4] == [0; 4] {
        Err(stamp[4])
    } else {
        Ok(stamp)
    }
}

/// 0x15711c0. The mapper supplies the opaque return word of 0x15b1080.
#[unsafe(no_mangle)]
pub fn foundation_fixed_items(out: &mut [u8; 16], text: &str, map: fn(u8) -> u64) {
    match parse(text) {
        Ok(stamp) => {
            out[4..].copy_from_slice(&stamp);
            out[..4].fill(0);
        }
        Err(kind) => {
            out[8..].copy_from_slice(&map(kind).to_le_bytes());
            out[..4].copy_from_slice(&1u32.to_le_bytes());
        }
    }
}
