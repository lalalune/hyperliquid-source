#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
#[serde(from = "Vec<u8>")]
struct Payload(bytes::Bytes);
impl From<Vec<u8>> for Payload {
    fn from(b: Vec<u8>) -> Self {
        Self(b.into())
    }
}
#[derive(Deserialize)]
struct LogData {
    topics: Vec<[u8; 32]>,
    data: Payload,
}
#[derive(Deserialize)]
struct Log {
    data: LogData,
    address: [u8; 20],
}
#[derive(Deserialize)]
struct ReceiptWire {
    tx_type: u8,
    success: bool,
    cumulative_gas_used: u64,
    logs: Vec<Log>,
}
#[derive(Deserialize)]
struct Dynamic {
    price: u128,
    input: Payload,
    list: Vec<Payload>,
    rest: [u64; 17],
}
#[derive(Deserialize)]
struct Legacy {
    price: u128,
    input: Payload,
    rest: [u64; 12],
}
#[derive(Deserialize)]
enum TransactionWire {
    Legacy(Legacy),
    Eip2930(Dynamic),
    Eip1559(Dynamic),
    Eip4844(Dynamic),
    Eip7702(Dynamic),
}
#[derive(Deserialize)]
struct SystemTxWire {
    tx: TransactionWire,
    receipt: Option<ReceiptWire>,
    from: Option<[u8; 20]>,
}
const _: [(); 288] = [(); size_of::<SystemTxWire>()];
const _: [(); 224] = [(); size_of::<TransactionWire>()];
pub fn exercise(bytes: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Vec<ReceiptWire>>(bytes)));
    drop(black_box(rmp_serde::from_slice::<Vec<TransactionWire>>(
        bytes,
    )));
    drop(black_box(rmp_serde::from_slice::<Vec<SystemTxWire>>(bytes)));
}
