
/// Internal block contents after lifting the wire transactions.
pub struct BlockBody {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Withdrawals>,
}

impl From<BlockBodyWire> for BlockBody {
    fn from(wire: BlockBodyWire) -> Self {
        Self {
            transactions: wire.transactions.into_iter().map(TransactionSigned::from).collect(),
            ommers: wire.ommers,
            withdrawals: wire.withdrawals,
        }
    }
}

impl<'de> Deserialize<'de> for EvmBlock {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        EvmBlockWire::deserialize(d).and_then(|w| w.try_into().map_err(de::Error::custom))
    }
}
