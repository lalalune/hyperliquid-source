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

/// Values live on the successful path through 0x517b760. The trigger
/// helper's quotient is ignored for a limit row (kind 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Converted {
    pub asset: u64,
    pub price: u64,
    pub lots: u64,
    pub size_step: u64,
    pub trigger_price: u64,
}

impl Converted {
    /// Apply only the success stores after all checks, including the band
    /// check. The caller supplies initialized scratch bytes. Inactive input
    /// bytes copied by the target have no implied business meaning.
    pub fn success(&self, row: &InputRow, mut scratch: Image) -> Image {
        let size = u64::from_le_bytes(row[24..32].try_into().unwrap());
        scratch[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        scratch[8..16].copy_from_slice(&u64::from(size >= self.size_step).to_le_bytes());
        scratch[16..24].copy_from_slice(&self.lots.to_le_bytes());
        if row[9] == 2 {
            scratch[24..32].copy_from_slice(&row[..8]);
        } else {
            scratch[24..32].copy_from_slice(&self.trigger_price.to_le_bytes());
        }
        scratch[32..34].copy_from_slice(&row[8..10]);
        scratch[40..48].copy_from_slice(&self.price.to_le_bytes());
        scratch[48..56].copy_from_slice(&self.asset.to_le_bytes());
        scratch[56] = row[53] ^ 1;
        scratch[57] = row[54];
        scratch[58..75].copy_from_slice(&row[36..53]);
        scratch
    }
}
