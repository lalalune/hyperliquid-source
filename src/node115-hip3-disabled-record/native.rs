//! Checked input projection for the successful #115 record writer.
use super::{Date, DisabledState, Record, Time, Timestamp};

fn timestamp(bytes: &[u8]) -> Option<Timestamp> {
    let word = i32::from_le_bytes(bytes[..4].try_into().ok()?);
    let year = word >> 13;
    let ordinal = ((word >> 4) & 511) as u16;
    // The native display table uses bit 3 to select the common-year column.
    // Date derives that column from the year. Require agreement before
    // using it. The three low bits are invisible to this display path.
    let common = Date::new(year, 366).is_none();
    if (word & 8 != 0) != common {
        return None;
    }
    Some(Timestamp {
        date: Date::new(year, ordinal)?,
        time: Time::new(
            u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            u32::from_le_bytes(bytes[8..12].try_into().ok()?),
        )?,
    })
}

impl Record {
    /// Read the 34 bytes consumed by the Linux x86-64 writer at 0x2bc06a0.
    /// Trailing storage is ignored. None denotes input outside the supported
    /// display domain, without predicting native malformed-input behavior.
    pub fn from_native_prefix(bytes: &[u8]) -> Option<Self> {
        let prefix = bytes.get(..34)?;
        Some(Self {
            n_reserve_deployments_used: u64::from_le_bytes(prefix[..8].try_into().ok()?),
            last_settlement_time: timestamp(&prefix[8..20])?,
            deploy_time: timestamp(&prefix[20..32])?,
            disabled_state: match prefix[32] {
                0 => DisabledState::Na,
                1 => DisabledState::UserDisabled,
                2 => DisabledState::ValidatorDisabled,
                3 => DisabledState::M,
                _ => return None,
            },
            m: match prefix[33] {
                0 => false,
                1 => true,
                _ => return None,
            },
        })
    }
}
