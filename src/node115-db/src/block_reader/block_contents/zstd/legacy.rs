//! One-shot v01–v07 frames admitted by the #115 multi-frame reader.
//! The magic has already been consumed. Every call starts a separate history.
//! See RE-009-i3910-legacy44 for the compiler graph and native observations.
mod literals;
mod sequences;

use super::{InvalidZstd, Result, byte, number, room, take};

const BLOCK: usize = 128 * 1024;

fn header(version: u8, input: &mut &[u8]) -> Result<(usize, Option<usize>)> {
    if version <= 3 {
        return Ok((0, None));
    }
    let flags = byte(input)?;
    let (id, width) = match version {
        4 | 5 if flags < 16 => return Ok((0, None)),
        6 if flags & 32 == 0 => (0, [0, 1, 2, 8][usize::from(flags >> 6)]),
        7 if flags & 8 == 0 => {
            let direct = flags & 32 != 0;
            if !direct {
                // 10 + (window >> 3) with an optional fractional part.
                // A 2^27-byte window is accepted, anything larger is not.
                if byte(input)? > 17 * 8 {
                    return Err(InvalidZstd);
                }
            }
            let id = number(input, [0, 1, 2, 4][usize::from(flags & 3)])?;
            (id, [usize::from(direct), 2, 4, 8][usize::from(flags >> 6)])
        }
        _ => return Err(InvalidZstd),
    };
    let size = number(input, width)? + if width == 2 { 256 } else { 0 };
    if version == 7 && flags & 32 != 0 && (size as u32) > 1 << 27 {
        return Err(InvalidZstd);
    }
    // ZSTD_getFrameContentSize coalesces legacy zero and unknown. The
    // other sentinel (-2) is rejected by the caller at 0x628db06.
    let declared = match size as u64 {
        0 | u64::MAX => None,
        n if n == u64::MAX - 1 => return Err(InvalidZstd),
        _ => Some(size),
    };
    Ok((id, declared))
}

pub(super) fn frame(
    magic: usize,
    input: &mut &[u8],
    output: &mut Vec<u8>,
    capacity: usize,
    dictionary: &[u8],
) -> Result<()> {
    let version = match magic {
        0x1eb5_2ffd => 1,
        0xfd2f_b522..=0xfd2f_b527 => magic as u8 - 0x20,
        _ => return Err(InvalidZstd),
    };
    let (requested, declared) = header(version, input)?;
    let start = output.len();
    if declared.is_some_and(|n| n > capacity - start) {
        return Err(InvalidZstd);
    }

    let mut literals = literals::Literals::default();
    let mut sequences = sequences::History::new(version);
    // v01–v04 never receive the caller's dictionary. Later codecs treat
    // only their own magic as a dictionary containing entropy tables.
    let mut history = if version < 5 { &[][..] } else { dictionary };
    let magic = (0xec30_a430u32 + u32::from(version)).to_le_bytes();
    let mut id = 0;
    let prefix = if version == 7 { 8 } else { 4 };
    if history.len() >= prefix && history.starts_with(&magic) {
        history = &history[4..];
        if version == 7 {
            id = number(&mut history, 4)?;
        }
        let size = history.len();
        // These three one-shot decoders continue after a rejected
        // dictionary header. The ID and any prior offsets already read
        // remain visible, but no tables or external bytes are installed.
        if literals.load_dictionary(&mut history, version).is_err()
            || sequences.load_dictionary(&mut history, size).is_err()
        {
            literals = literals::Literals::default();
            history = &[];
        }
    }
    if requested != 0 && requested != id {
        return Err(InvalidZstd);
    }
    loop {
        let [first, hi, lo] = *take(input, 3)?.first_chunk::<3>().ok_or(InvalidZstd)?;
        let kind = first >> 6;
        let count = (usize::from(first & 7) << 16) + usize::from(u16::from_be_bytes([hi, lo]));
        // v07 can carry checksum bits in the end header. Its one-shot
        // decoder returns on that header without comparing the checksum.
        if kind == 3 || (version < 7 && kind <= 1 && count == 0) {
            break;
        }
        match kind {
            0 => {
                let available = capacity - output.len();
                let mut block = take(input, count)?;
                let text = literals.decode(&mut block, version, available)?;
                sequences.expand(block, text, history, output, start, capacity)?;
            }
            1 => {
                let data = take(input, count)?;
                room(output, count, capacity)?;
                output.extend_from_slice(data);
            }
            2 if version == 7 => {
                let value = byte(input)?;
                let end = room(output, count, capacity)?;
                output.resize(end, value);
            }
            _ => return Err(InvalidZstd),
        }
    }
    if declared.is_some_and(|n| n != output.len() - start) {
        return Err(InvalidZstd);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
