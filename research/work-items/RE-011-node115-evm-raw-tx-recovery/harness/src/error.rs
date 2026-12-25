//! Stand-in for the 96-byte error enum. Only the first three variants are used; the others give it the size, the
//! one-byte tag and a drop function that is not inlined.
pub enum EthApiError {
    Empty,
    FailedToDecode,
    InvalidSignature,
    Code(u8),
    Text(String),
    Texts(Vec<String>),
    Pair(Box<Pair>),
    Dynamic(Box<dyn std::error::Error + Send + Sync>),
    Shared(std::sync::Arc<Pair>),
    Wide([u64; 11]),
}
pub struct Pair {
    pub first: String,
    pub second: String,
}
