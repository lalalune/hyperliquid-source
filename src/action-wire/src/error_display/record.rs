//! Default Display output for #115 payload arguments. No input word is ever
//! converted into a native pointer. See RE-005-node115-action-error-arguments.
use super::{nested, render_error, Argument, ArgumentSource};
use node115_date_time_display::{render, Date, Time};
use std::fmt::Write;

mod ethereum;
pub use ethereum::revert_message;

fn word(record: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        record.get(offset..)?.get(..8)?.try_into().ok()?,
    ))
}

fn narrow(record: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        record.get(offset..)?.get(..4)?.try_into().ok()?,
    ))
}

fn timestamp(fields: &[u8]) -> Option<String> {
    let packed = narrow(fields, 0)?;
    let date = Date::new((packed as i32) >> 13, ((packed >> 4) & 0x1ff) as u16)?;
    let time = Time::new(narrow(fields, 4)?, narrow(fields, 8)?)?;
    Some(render(date, time).as_str().to_owned())
}

fn slice_at<'a>(
    fields: &[u8],
    resolve: &mut impl FnMut(u64, usize) -> Option<&'a [u8]>,
) -> Option<&'a [u8]> {
    let address = word(fields, 0)?;
    let len = usize::try_from(word(fields, 8)?).ok()?;
    if len == 0 {
        return Some(&[]);
    }
    address.checked_add(len as u64)?;
    let bytes = resolve(address, len)?;
    (bytes.len() == len).then_some(bytes)
}

fn order<'a>(
    fields: &[u8],
    resolve: &mut impl FnMut(u64, usize) -> Option<&'a [u8]>,
) -> Option<String> {
    // 0x41c9b70 selects index 2 for an inline String with nonnegative capacity.
    // The other alternatives have a niche at 0x8000_0000_0000_0000.
    let first = word(fields, 0)?;
    let Some(index) = first.checked_sub(1 << 63) else {
        let asset = std::str::from_utf8(slice_at(fields.get(8..)?, resolve)?).ok()?;
        let minimum = f64::from_bits(word(fields, 24)?);
        return Some(format!(
            "Order must have minimum value of {minimum} {asset}."
        ));
    };
    Some(match index {
        1 => format!(
            "Order must have minimum value of ${}.",
            f64::from_bits(word(fields, 8)?)
        ),
        6 => format!(
            "Post only order would have immediately matched, bbo was {}@{}.",
            f64::from_bits(word(fields, 8)?),
            f64::from_bits(word(fields, 16)?)
        ),
        _ => nested::order(u8::try_from(index).ok()?)?.to_owned(),
    })
}

fn argument<'a>(
    arg: Argument,
    record: &[u8],
    resolve: &mut impl FnMut(u64, usize) -> Option<&'a [u8]>,
    display: &mut impl FnMut(u64, u64) -> Option<String>,
) -> Option<String> {
    let offset = match arg.source {
        ArgumentSource::PayloadRef(n) | ArgumentSource::PayloadWord(n) => n,
        _ => return arg.scalar(record),
    };
    let fields = record.get(offset..)?;
    Some(match arg.formatter_va {
        0x4228d20 | 0x4228da0 => {
            let mut text = String::with_capacity(42);
            text.push_str("0x");
            for b in fields.get(..20)? {
                write!(text, "{b:02x}").ok()?;
            }
            text
        }
        0x38db4d0 => format!("Perp({})", word(fields, 0)?),
        0x3c4cda0 => match narrow(fields, 0)? {
            0 => "Cross".to_owned(),
            1 => format!("Isolated {{ asset: Perp({}) }}", word(fields, 8)?),
            _ => return None,
        },
        0x46dd820 => fields.first()?.to_string(),
        // 0x430432f branches past the last digit when the leverage
        // word is zero. That synthetic input produces an empty field.
        0x4228de0 => match narrow(fields, 0)? {
            0 => String::new(),
            leverage => leverage.to_string(),
        },
        0x46dd620 => word(fields, 0)?.to_string(),
        0x3d526f0 => timestamp(fields)?,
        0x41c68e0 => nested::borrow(*fields.first()?)?.to_owned(),
        0x41c6910 => nested::outcome(*fields.first()?)?.to_owned(),
        0x41c6930 => nested::cancel(*fields.first()?)?.to_owned(),
        0x44dbec0 => nested::event(*fields.first()?)?.to_owned(),
        0x44dbf20 => return ethereum::render(fields, resolve, display),
        0x41c6920 => order(fields, resolve)?,
        0x3d81950 => format!("{:?}", slice_at(fields.get(8..)?, resolve)?),
        0x44dbf70 | 0x4228d60 | 0x46dd7f0 => {
            // The last arm copies a slice pair, the other two borrow a String.
            let skip = if arg.formatter_va == 0x46dd7f0 { 0 } else { 8 };
            let bytes = slice_at(fields.get(skip..)?, resolve)?;
            std::str::from_utf8(bytes).ok()?.to_owned()
        }
        _ => return arg.scalar(record),
    })
}

/// Format an error with separately supplied backing storage. The resolver
/// receives the opaque address and byte count of each nonempty slice and
/// must return exactly that many bytes. Unavailable data, unsupported nested
/// errors and truncated fields return None.
pub fn render_record_with<'a>(
    record: &[u8],
    resolve: impl FnMut(u64, usize) -> Option<&'a [u8]>,
) -> Option<String> {
    render_record_with_display(record, resolve, |_, _| None)
}

/// Render external error objects from an independently recorded Display
/// result. The two callback arguments are opaque object and vtable keys.
/// Neither is a native pointer in the reader's address space.
pub fn render_record_with_display<'a>(
    record: &[u8],
    mut resolve: impl FnMut(u64, usize) -> Option<&'a [u8]>,
    mut display: impl FnMut(u64, u64) -> Option<String>,
) -> Option<String> {
    let tag = u16::from_le_bytes(record.get(..2)?.try_into().ok()?);
    render_error(tag, |arg| argument(arg, record, &mut resolve, &mut display))
}
