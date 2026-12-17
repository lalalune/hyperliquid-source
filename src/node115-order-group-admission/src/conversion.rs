//! Input traversal and result routing in #115 0x59316a0. The helpers
//! supply complete initialized synthetic images. Their internal business
//! rules and native allocator are outside this projection.
use crate::{
    prepared::{finish, Checks},
    PreparedRow, ProjectionError,
};

pub type InputRow = [u8; 56];
pub type Image = [u8; 112];

pub trait Conversion: Checks {
    fn precheck(&mut self, rows: &[InputRow], parameter: u32) -> Image;
    fn convert(&mut self, row: &InputRow, identity: &[u8; 20]) -> Image;
}

/// Logical ownership after the consumer's branch at 0x5565186.
/// Only status is defined for local or status-only late rejections.
/// Early helper failures retain all 112 bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum Batch {
    Prepared(Vec<PreparedRow>),
    Rejected([Image; 1]),
}

fn successful(image: &Image) -> bool {
    image[..2] == 0x1a2u16.to_le_bytes()
}

/// The slice supplies the original descriptor's actual rows. The output
/// descriptor uses caller-supplied opaque capacity/pointer words because
/// Rust Vec allocation and native allocation are independent.
pub fn prepare(
    input: &[u8; 88],
    rows: &[InputRow],
    identity: &[u8; 20],
    descriptor: [u64; 2],
    helpers: &mut impl Conversion,
    output: &mut Image,
) -> Result<Batch, ProjectionError> {
    let mode = u32::from_le_bytes(input[80..84].try_into().unwrap());
    if mode > 3 {
        return Err(ProjectionError::UnsupportedMode);
    }
    let parameter = if mode == 3 {
        u32::from_le_bytes(input[84..].try_into().unwrap())
    } else {
        0
    };
    let initial = helpers.precheck(rows, parameter);
    if !successful(&initial) {
        *output = initial;
        return Ok(Batch::Rejected([initial]));
    }
    let mut prepared = Vec::new();
    for row in rows {
        if row[54] == 2 {
            break;
        }
        let result = helpers.convert(row, identity);
        if !successful(&result) {
            *output = result;
            return Ok(Batch::Rejected([result]));
        }
        prepared.push(result[8..80].try_into().unwrap());
    }
    let [capacity, pointer] = descriptor;
    let status = finish(input, capacity, pointer, &prepared, helpers, output)?;
    Ok(if status == 0x1a2 {
        Batch::Prepared(prepared)
    } else {
        Batch::Rejected([*output])
    })
}
