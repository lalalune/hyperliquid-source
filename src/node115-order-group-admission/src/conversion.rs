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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScaleError {
    /// Outside the metadata domain. The target takes a separate cold path.
    InvalidDecimals,
    Status(u16),
}

impl Converted {
    /// Numeric stage after metadata lookup, before 0x5aed4a0. Requires a
    /// valid variant layout. A successful scale does not authorize an order.
    pub fn scale(row: &InputRow, asset: u64, decimals: u8) -> Result<Self, ScaleError> {
        if decimals > 6 {
            return Err(ScaleError::InvalidDecimals);
        }
        let word = |offset: usize| u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap());
        let price_step = 10u64.pow(2 + u32::from(decimals));
        let size_step = 10u64.pow(8 - u32::from(decimals));
        let scaled_price = |raw: u64| {
            if raw == 0 || !raw.is_multiple_of(price_step) {
                Err(ScaleError::Status(0x69))
            } else {
                Ok(raw / price_step)
            }
        };
        let price = scaled_price(word(16))?;
        let size = word(24);
        if !size.is_multiple_of(size_step) {
            return Err(ScaleError::Status(0x6a));
        }
        let trigger_price = if row[9] == 2 {
            0
        } else {
            scaled_price(word(0))?
        };
        Ok(Self {
            asset,
            price,
            lots: size / size_step,
            size_step,
            trigger_price,
        })
    }
}

/// Branch following the market lookup at 0x517bb28. On continuation the
/// returned image is the reused helper slot, no longer a tagged result.
/// On rejection it is the caller's complete output image. Both buffers
/// must be initialized independently when modelling inactive bytes.
pub fn after_lookup(
    row: &InputRow,
    mut lookup: Image,
    mut destination: Image,
) -> Result<Image, Image> {
    if !successful(&lookup) {
        return Err(lookup);
    }
    if row[36] == 1 {
        let id = &row[37..53];
        if id.iter().all(|&byte| byte == 0) {
            destination[..2].copy_from_slice(&0x84u16.to_le_bytes());
            return Err(destination);
        }
        lookup[..16].copy_from_slice(id);
    }
    Ok(lookup)
}

/// Logical view of the two ordered sets and the market fields read by
/// 0x5aed4a0. The account row lookup remains external. The default byte
/// requires an already validated market and local asset index.
pub struct Market<'a> {
    pub halted: &'a std::collections::BTreeSet<u64>,
    pub users: &'a std::collections::BTreeSet<[u8; 20]>,
    pub limit: u64,
    pub account_word: u64,
    pub mode: u8,
    pub default_enabled: u8,
}

impl Converted {
    /// Produce the helper image consumed by after_lookup. The 24 bytes
    /// following the inner reason word come from separate stack scratch.
    /// Assumes the row is the input used for scaling, with a Boolean flag.
    pub fn lookup(
        &self,
        row: &InputRow,
        user: &[u8; 20],
        market: &Market<'_>,
        account: impl FnOnce(&[u8; 20], u64) -> Option<u32>,
        reason_tail: &[u8; 24],
        mut slot: Image,
    ) -> Image {
        let reducing = row[54] != 0;
        let status: u16 = if self.lots == 0 && !reducing {
            0x62
        } else if market.halted.contains(&self.asset) {
            0x75
        } else if market.account_word == 1 << 63 {
            0x1a2
        } else {
            let enabled = account(user, self.asset).unwrap_or(u32::from(market.default_enabled));
            let reason = match (enabled, market.mode, reducing) {
                (0, 0, _) => Some(22u64),
                (0, 1, false) => Some(21),
                _ => None,
            };
            if let Some(code) = reason {
                let external = match self.asset {
                    0..=9999 => self.asset as u32,
                    10000..=99_899_999 => self.asset as u32 + 100_000,
                    _ => u32::MAX,
                };
                slot[4..8].copy_from_slice(&external.to_le_bytes());
                slot[8..16].copy_from_slice(&((1 << 63) | code).to_le_bytes());
                slot[16..40].copy_from_slice(reason_tail);
                0xc8
            } else if market.users.len() as u64 >= market.limit && !market.users.contains(user) {
                0x177
            } else {
                0x1a2
            }
        };
        slot[..2].copy_from_slice(&status.to_le_bytes());
        slot
    }
}
