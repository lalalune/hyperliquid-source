//! Wire layout projection for 0x232baa0, 0x232d8b0, 0x2787e80 and 0x2cd7fb0.
//! A pair has four words. Only the leading 16-byte configuration extent
//! is assumed. The observed writers choose little endian.
#[path = "length.rs"]
mod length;
pub use length::{length, EncodeError, Writer};
pub type Pair = (Box<[u8]>, Box<[u8]>);
pub enum Message {
    Batch(Vec<Pair>),
    Done,
}
#[repr(C)]
pub struct Encoder<T> {
    pub config: Option<usize>,
    pub output: T,
}
#[inline(always)]
fn field<W: Writer>(data: &[u8], enc: &mut Encoder<W>) -> Result<(), EncodeError> {
    length::length(&mut enc.output, false, data.len() as u64)?;
    enc.output.write(data)
}
#[inline(never)]
pub fn pair(row: &Pair, enc: &mut Encoder<Vec<u8>>) -> Result<(), EncodeError> {
    field(&row.0, enc)?;
    field(&row.1, enc)?;
    Ok(())
}
#[inline(never)]
pub fn message(msg: &&Message, enc: &mut Encoder<Vec<u8>>) -> Result<(), EncodeError> {
    match msg {
        Message::Batch(rows) => {
            enc.output.write(&[0])?;
            elements(rows, enc)?;
        }
        Message::Done => enc.output.write(&[1])?,
    }
    Ok(())
}
#[inline(never)]
pub fn size(rows: &Vec<Pair>, enc: &mut Encoder<usize>) -> Result<(), EncodeError> {
    let len = rows.len() as u64;
    length::length(&mut enc.output, false, len)?;
    for row in rows {
        size_pair(row, enc)?;
    }
    Ok(())
}
pub fn append(page: &mut Vec<Pair>, rows: &[Pair]) {
    page.extend_from_slice(rows);
}

#[inline(always)]
fn elements(rows: &Vec<Pair>, enc: &mut Encoder<Vec<u8>>) -> Result<(), EncodeError> {
    let len = rows.len() as u64;
    length::length(&mut enc.output, false, len)?;
    for row in rows {
        pair(row, enc)?;
    }
    Ok(())
}
#[inline(always)]
fn size_pair(row: &Pair, enc: &mut Encoder<usize>) -> Result<(), EncodeError> {
    field(&row.0, enc)?;
    field(&row.1, enc)?;
    Ok(())
}

#[inline(never)]
pub fn encode(msg: &Message, config: Option<usize>) -> Result<Vec<u8>, EncodeError> {
    let capacity = encoded_size(&msg, config)?;
    let mut data = Encoder {
        config,
        output: Vec::with_capacity(capacity),
    };
    message(&msg, &mut data)?;
    Ok(data.output)
}
#[inline(always)]
fn encoded_size(msg: &&Message, config: Option<usize>) -> Result<usize, EncodeError> {
    let mut enc = Encoder {
        config,
        output: 0usize,
    };
    match msg {
        Message::Batch(rows) => {
            enc.output.write(&[0])?;
            size(rows, &mut enc)?;
        }
        Message::Done => enc.output.write(&[1])?,
    }
    Ok(enc.output)
}
