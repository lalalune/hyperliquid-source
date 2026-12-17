/// Failed reservation in the signing writer. A data failure leaves the marker
/// committed, even if there was room for part of the big-endian payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UintWriteError {
    Marker,
    Data,
}

impl UintWriteError {
    pub fn committed(self) -> usize {
        match self {
            Self::Marker => 0,
            Self::Data => 1,
        }
    }

    /// Three initialized error words from the cancel serializer at 0x46abffb.
    pub fn cancel_error_words(self) -> [u64; 3] {
        [1 << 63, self.committed() as u64, 0x26_0000_0003]
    }
}

/// Write a cancel integer to the unused tail of a buffer, returning its size.
/// Models 0x3d517e0 when growth is unavailable. Each insufficient reservation
/// fails at the corresponding native growth site. On error advance the cursor
/// by only `error.committed()`.
pub fn write_uint_into(spare: &mut [u8], n: u64) -> Result<usize, UintWriteError> {
    let (marker, data) = spare.split_first_mut().ok_or(UintWriteError::Marker)?;
    let (code, width) = match n {
        0..=127 => (n as u8, 0),
        128..=255 => (0xcc, 1),
        256..=65535 => (0xcd, 2),
        65536..=0xffff_ffff => (0xce, 4),
        _ => (0xcf, 8),
    };
    *marker = code;
    let dst = data.get_mut(..width).ok_or(UintWriteError::Data)?;
    dst.copy_from_slice(&n.to_be_bytes()[8 - width..]);
    Ok(1 + width)
}
