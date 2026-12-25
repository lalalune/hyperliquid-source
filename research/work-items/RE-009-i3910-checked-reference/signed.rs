// The two destructor loops in 0x188f050 use stride 0x150. They release
// converted transactions. Keep the wire type at the deserializer boundary.
pub struct BlockBody {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Withdrawals>,
}

impl From<BlockBodyWire> for BlockBody {
    fn from(wire: BlockBodyWire) -> Self {
        Self {
            transactions: wire.transactions.into_iter().map(Into::into).collect(),
            ommers: wire.ommers,
            withdrawals: wire.withdrawals,
        }
    }
}

const _: () = assert!(std::mem::size_of::<TransactionSigned>() == 0x150);
const _: () = assert!(std::mem::size_of::<TransactionSignedWire>() == 0x130);
