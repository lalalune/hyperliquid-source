#![no_std]
extern crate alloc;
use alloc::boxed::Box;
use owned_stamp::{StampError, foundation_owned_stamp};

/// Reader fields used by the quoted timestamp path.
#[repr(C)]
pub struct Reader<'a> {
    pub scratch: alloc::vec::Vec<u8>,
    pub input: &'a [u8],
    pub cursor: usize,
}

/// 0x159ce10 for message errors. A located error bypasses reader access.
/// The reader must have a valid cursor when a position is required.
#[unsafe(no_mangle)]
pub fn foundation_locate_stamp(error: Box<StampError>, reader: &Reader<'_>) -> Box<StampError> {
    if error.line != 0 {
        return error;
    }
    foundation_rebox_stamp(reader, *error)
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn foundation_rebox_stamp(reader: &Reader<'_>, error: StampError) -> Box<StampError> {
    let (line, column) = node115_json_error_position::position(reader.input, reader.cursor)
        .expect("reader cursor outside input");
    Box::new(StampError {
        line: line as usize,
        column: column as usize,
        ..error
    })
}

/// Non-message errors stop before native error materialization.
#[derive(Debug, PartialEq, Eq)]
pub enum Boundary {
    Eof { code: u64, line: u64, column: u64 },
    OtherToken,
    Scanner(u64),
}

/// 0x15961f0 with a valid cursor. Only completed timestamp results
/// populate out. Scanner failures bypass the timestamp position fixup.
#[unsafe(no_mangle)]
pub fn foundation_read_stamp(
    out: &mut [u8; 16],
    reader: &mut Reader<'_>,
) -> Result<Option<Box<StampError>>, Boundary> {
    use node115_json_string_scanner::{TextOutput, scan_utf8};
    loop {
        match reader.input.get(reader.cursor) {
            Some(b' ' | b'\r' | b'\n' | b'\t') => reader.cursor += 1,
            Some(b'"') => break,
            Some(_) => return Err(Boundary::OtherToken),
            None => {
                let (line, column) =
                    node115_json_error_position::position(reader.input, reader.cursor).unwrap();
                return Err(Boundary::Eof {
                    code: 5,
                    line,
                    column,
                });
            }
        }
    }
    reader.cursor += 1;
    reader.scratch.clear();
    let (TextOutput::Borrowed(text) | TextOutput::Scratch(text)) =
        scan_utf8(reader.input, &mut reader.cursor, &mut reader.scratch)
            .map_err(|e| Boundary::Scanner(e.code))?;
    let mut inner = [0; 16];
    if let Some(error) = foundation_owned_stamp(&mut inner, text) {
        let located = foundation_locate_stamp(error, reader);
        out[8..].copy_from_slice(&core::ptr::from_ref(&*located).addr().to_le_bytes());
        out[..4].copy_from_slice(&1u32.to_le_bytes());
        Ok(Some(located))
    } else {
        *out = inner;
        Ok(None)
    }
}
