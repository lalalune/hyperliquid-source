use node115_u32_varint::{ReadError, read_u32_slow};
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for marker in 0..=255 {
        let bytes = [marker, 0x81, 0x23, 0x45, 0xfe, 0xab];
        for len in 0..=bytes.len() {
            for flag in 0..=255 {
                let mut rest = &bytes[..len];
                let (tag, value) = match read_u32_slow(&mut rest, flag) {
                    Ok(value) => (18, value),
                    Err(ReadError::UnexpectedEnd { additional }) => (0, additional as u32),
                    Err(ReadError::Invalid { found_raw }) => (3, found_raw.into()),
                    Err(ReadError::Limit) => panic!("unexpected charge"),
                };
                let advance = rest.as_ptr().addr() - bytes.as_ptr().addr();
                out.write_all(&[tag, advance as u8, rest.len() as u8])?;
                out.write_all(&value.to_le_bytes())?;
            }
        }
    }
    out.flush()
}
