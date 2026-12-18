use revm_context_interface::result::InvalidTransaction;
use std::borrow::Cow;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum RpcTx {
    Low(u64, u64),
    High,
    NonceMax,
    T3,
    Size,
    Funds([u64; 4], [u64; 4]),
    T6,
    Overflow,
    Intrinsic,
    Block,
    T10,
    Unsupported,
    Tip,
    T13,
    T14,
    Price,
    Code,
    T17,
    T18,
    T19,
    T20,
    T21,
    T22,
    T23,
    Chain,
    T25,
    List,
    Fee,
    Hashes,
    BlobPrice,
    Version,
    Empty,
    Many(usize),
    Create,
    Auth,
    AuthFields,
    T36,
    Other(Box<dyn Send + Sync>),
}
pub enum Data {
    Borrowed(&'static str),
    Owned(Box<str>),
    Absent(Option<&'static str>),
}
pub enum CodeVal {
    C0,
    C1,
    C2,
    C3,
    C4,
    C5,
    Server(i32),
}
pub struct Error {
    pub code: CodeVal,
    pub message: Cow<'static, str>,
    pub data: Data,
}
#[inline(always)]
fn other(e: Error) -> RpcTx {
    RpcTx::Other(Box::new(e))
}
#[no_mangle]
pub fn convert(input: InvalidTransaction) -> RpcTx {
    use InvalidTransaction::*;
    use RpcTx::*;
    match input {
        PriorityFeeGreaterThanMaxFee => Tip,
        GasPriceLessThanBasefee => Price,
        CallerGasLimitMoreThanBlock | TxGasLimitGreaterThanCap { .. } => Block,
        CallGasCostMoreThanGasLimit { .. } => Intrinsic,
        GasFloorMoreThanGasLimit { .. } => Intrinsic,
        RejectCallerWithCode => Code,
        LackOfFundForMaxFee { fee, balance } => Funds((*fee).into_limbs(), (*balance).into_limbs()),
        OverflowPaymentInTransaction => Overflow,
        NonceOverflowInTransaction => NonceMax,
        NonceTooHigh { .. } => High,
        NonceTooLow { tx, state } => Low(tx, state),
        CreateInitCodeSizeLimit => Size,
        InvalidChainId | MissingChainId => Chain,
        AccessListNotSupported => List,
        MaxFeePerBlobGasNotSupported => Fee,
        BlobVersionedHashesNotSupported => Hashes,
        BlobGasPriceGreaterThanMax { .. } => BlobPrice,
        EmptyBlobs => Empty,
        BlobCreateTransaction => Create,
        TooManyBlobs { have, .. } => Many(have),
        BlobVersionNotSupported => Version,
        AuthorizationListNotSupported => Auth,
        AuthorizationListInvalidFields | EmptyAuthorizationList => AuthFields,
        Eip2930NotSupported | Eip1559NotSupported | Eip4844NotSupported | Eip7702NotSupported
        | Eip7873NotSupported => Unsupported,
        Eip7873MissingTarget => other(Error {
            code: CodeVal::Server(-32603),
            message: input.to_string().into(),
            data: Data::Absent(None),
        }),
        _ => other(Error {
            code: CodeVal::Server(-32603),
            message: input.to_string().into(),
            data: Data::Absent(None),
        }),
    }
}
fn main() {
    std::hint::black_box(convert as fn(_) -> _);
}
