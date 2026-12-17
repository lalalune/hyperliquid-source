//! Asset namespace and pre-scale checks at #115 0x517b760.
use super::{ActivationState, Admission, AdmissionError, Image, InputRow, Market, PriceBuffers};

/// Selected fields of a 0x510-byte entry. The two slices have independent bounds.
pub struct Dex<'a> {
    pub index: u64,
    pub assets: &'a [[u8; 32]],
    pub marks: &'a [[u8; 96]],
}

pub struct Registry<'a> {
    pub dexes: &'a [Dex<'a>],
    /// Constants read by 0x421a3c0, distinct from the band exemptions.
    pub restricted: &'a [[u8; 20]; 8],
    pub exempt: &'a [[u8; 20]; 8],
    pub state: &'a ActivationState,
}

impl<'a> Registry<'a> {
    /// The spot lookup must include the reverse mapping check at 0x46aacc0.
    /// Only a valid perp reaches the continuation, with the same scratch
    /// that the target reuses for trigger scaling and market lookup.
    pub fn admit_asset(
        &self,
        row: &InputRow,
        user: &[u8; 20],
        mut buffers: PriceBuffers,
        spot: impl super::spot::Lookup,
        market: impl FnOnce(u64) -> Market<'a>,
        convert: impl FnOnce(Admission<'a>, PriceBuffers) -> Result<Image, AdmissionError>,
    ) -> Result<Image, AdmissionError> {
        let external = u32::from_le_bytes(row[32..36].try_into().unwrap());
        let asset = match external {
            0..=9_999 => u64::from(external),
            110_000..=99_999_999 => u64::from(external - 100_000),
            _ => {
                let key = if external < 110_000 {
                    external - 10_000
                } else {
                    external
                };
                // Resolver errors copy the whole helper image. A successful
                // spot resolution is rejected locally with just a word.
                let resolved = spot.resolve(u64::from(key)).map_err(AdmissionError::Spot)?;
                return Ok(match resolved {
                    Some(_) => status(buffers.destination, 0x67),
                    None => status(buffers.slot, 0x195),
                });
            }
        };
        let index = asset / 10_000;
        let local = (asset % 10_000) as usize;
        let entry = self
            .dexes
            .get(index as usize)
            .and_then(|dex| dex.assets.get(local).map(|metadata| (dex, metadata)));
        let Some((dex, metadata)) = entry else {
            buffers.slot[8..16].copy_from_slice(&asset.to_le_bytes());
            return Ok(status(buffers.slot, 0x64));
        };
        if row[54] & 1 == 0 && self.restricted.contains(user) {
            return Ok(status(buffers.destination, 0x19c));
        }
        // The resolver checks length only. The caller checks the stored
        // index after the identity gate and takes a cold exit on mismatch.
        if index != dex.index {
            return Err(AdmissionError::DexIdentity);
        }
        let decimals = metadata[29];
        if decimals > 6 {
            return Err(AdmissionError::InvalidDecimals);
        }
        buffers.slot = status(buffers.slot, 0x156);
        buffers.slot[8..16].fill(0);
        buffers.slot[16..24].copy_from_slice(&asset.to_le_bytes());
        convert(
            Admission {
                asset,
                decimals,
                market: market(asset),
                dex_count: self.dexes.len() as u64,
                marks: dex.marks,
                state: self.state,
                exempt: self.exempt,
            },
            buffers,
        )
    }
}

fn status(mut image: Image, code: u16) -> Image {
    image[..2].copy_from_slice(&code.to_le_bytes());
    image
}
