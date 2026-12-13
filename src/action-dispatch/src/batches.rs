//! Node #115 batch inputs after both shared admission checks.
//! The row collectors keep duplicates, unlike the set of admission keys.

#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Change {
    pub key: [u8; 24],
    pub order: [u8; 56],
}

/// 0x2702bb0..0x2702c23 passes the two fields separately to 0x2c26ca0.
impl From<&[u8; 80]> for Change {
    fn from(row: &[u8; 80]) -> Self {
        let (key, order) = row.split_at(24);
        Self {
            key: key.try_into().unwrap(),
            order: order.try_into().unwrap(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum OrderKey {
    Id(u64),
    Client([u8; 16]),
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Cancellation {
    pub asset: u32,
    pub key: OrderKey,
}

/// The byte at +0x18 of the input is independent of this kind byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CancelKind {
    ById = 2,
    ByClient = 3,
}

/// 0x231c620 reads a qword and the asset. The last four bytes are ignored.
impl From<&[u8; 16]> for Cancellation {
    fn from(row: &[u8; 16]) -> Self {
        Self {
            asset: u32::from_le_bytes(row[8..12].try_into().unwrap()),
            key: OrderKey::Id(u64::from_le_bytes(row[..8].try_into().unwrap())),
        }
    }
}

/// 0x231af70 preserves all 16 client bytes in their original order.
impl From<&[u8; 20]> for Cancellation {
    fn from(row: &[u8; 20]) -> Self {
        Self {
            asset: u32::from_le_bytes(row[16..].try_into().unwrap()),
            key: OrderKey::Client(row[..16].try_into().unwrap()),
        }
    }
}
