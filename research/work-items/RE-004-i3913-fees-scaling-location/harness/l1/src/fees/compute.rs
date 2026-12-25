//! Fee distribution of one fill and its conversion to the scaled amounts, #115 `0x46a6860`.
//! Names are inferences. The layout is the one rustc gives these fields.
//! The panic paths of the conversion are at the line and column that the node names.

/// An amount as the distribution computes it.
pub struct Amount(pub u64);
/// The same amount times 100.
pub struct Scaled(pub u64);
pub type Address = [u8; 20];

pub struct Share {
    pub numerator: u64,
    pub recipient: Address,
}
pub struct Primary<T> {
    pub total: T,
    pub recipient: Address,
}
pub struct Secondary<T> {
    pub rows: Vec<Share>,
    pub total: T,
    pub recipient: Address,
}
pub struct Distribution<T> {
    pub gross: T,
    pub rebate: T,
    pub primary: Option<Primary<T>>,
    pub secondary: Option<Secondary<T>>,
    pub protocol: T,
}
const _: () = {
    use std::mem::offset_of;
    type Row = Distribution<Amount>;
    assert!(offset_of!(Row, gross) == 0x60 && offset_of!(Row, rebate) == 0x68);
    assert!(offset_of!(Row, protocol) == 0x70 && offset_of!(Row, secondary) == 0x28);
    assert!(size_of::<Row>() == 0x78 && size_of::<Share>() == 0x20);
};

impl From<Amount> for Scaled {
    /// Panics if the result does not fit.
    #[inline]
    fn from(amount: Amount) -> Self {
        // Every amount of the distribution goes through this one place, so the
        // three panic paths of `scaled` name the same line and column.
        Scaled(amount.0.checked_mul(100).unwrap())
    }
}

impl Distribution<Amount> {
    /// Takes the distribution and moves the list of shares.
    pub fn scaled(self) -> Distribution<Scaled> {
        let Distribution { primary, secondary, gross, rebate, protocol } = self;
        Distribution {
            gross: gross.into(),
            rebate: rebate.into(),
            primary: primary.map(|s| Primary { total: s.total.into(), recipient: s.recipient }),
            secondary: secondary.map(|s| Secondary { rows: s.rows, total: s.total.into(), recipient: s.recipient }),
            protocol: protocol.into(),
        }
    }
}
