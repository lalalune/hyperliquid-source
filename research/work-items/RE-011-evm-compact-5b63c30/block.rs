// MIT. Compact JSON wire records. Payload boundaries are layout probes.
#[repr(C)]
pub struct SealedHeader {
    pub header: Header,
    pub hash: Hex<32>,
}
impl Serialize for SealedHeader {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("SealedHeader", 2)?;
        st.serialize_field("hash", &self.hash)?;
        st.serialize_field("header", &self.header)?;
        st.end()
    }
}

#[derive(Serialize)]
pub struct BlockBody {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Withdrawals>,
}

#[derive(Serialize)]
pub struct TransactionSigned {
    pub signature: Signature,
    pub transaction: TransactionWire,
}

#[derive(Serialize)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    #[serde(rename = "yParity", serialize_with = "parity")]
    pub y_parity: bool,
}

fn parity<S: serde::Serializer>(bit: &bool, s: S) -> Result<S::Ok, S::Error> {
    quantity::serialize(&u64::from(*bit), s)
}

type Address = H160;
type B256 = Hex<32>;
type Bytes = Data;
pub type TxKind = Option<Address>;

pub mod wide {
    pub fn serialize<S: serde::Serializer>(value: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("0x{value:x}"))
    }
}
