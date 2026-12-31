//! Per-block log selection, RE-011 #3922. Independent offline model.
#![forbid(unsafe_code)]
#![allow(dead_code)]

include!("types.rs");
#[cfg(test)]
mod cases;
use once_cell::sync::OnceCell;
use std::borrow::Cow;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// See RE-011-i3922-receipt-collector for these four fields.
struct Receipt {
    logs: Vec<Entry>,
    gas: u64,
    status: bool,
    kind: u8,
}

// Layout models only. The cached hash starts at a different offset in each arm.
#[repr(C, align(16))]
struct Signed<const SIZE: usize> {
    body: [u8; SIZE],
    hash: OnceLock<Hash>,
}

impl<const SIZE: usize> Signed<SIZE> {
    #[inline]
    fn hash(&self) -> &Hash {
        // Only the memoization boundary. Fixtures supply a precomputed hash.
        self.hash.get_or_init(|| self.body[..32].try_into().unwrap())
    }
}

#[repr(C, u64)]
enum Transaction {
    Legacy(Signed<216>),
    Access(Signed<232>),
    Dynamic(Signed<248>),
    Blob(Signed<280>),
    Authorization(Signed<264>),
}

impl Transaction {
    #[inline(never)]
    fn hash(&self) -> &Hash {
        #[cfg(test)]
        cases::READS.set(cases::READS.get() + 1);
        match self {
            Self::Legacy(tx) => tx.hash(),
            Self::Access(tx) => tx.hash(),
            Self::Dynamic(tx) => tx.hash(),
            Self::Blob(tx) => tx.hash(),
            Self::Authorization(tx) => tx.hash(),
        }
    }
}
// These opaque spans are never interpreted. Only the header fields and
// transaction vector that the collector reads are named.
#[repr(C)]
struct Block {
    fixture: Hash,
    prefix: [u64; 64],
    number: u64,
    middle: [u64; 2],
    timestamp: u64,
    tail: [u64; 24],
    cached: OnceCell<Hash>,
    transactions: Vec<Transaction>,
}
impl Block {
    fn hash(&self) -> Hash {
        *self.cached.get_or_init(|| header::supplied(&self.fixture))
    }
}

#[derive(Debug)]
enum Code {
    Parse,
    Limit,
    Request,
    Method,
    Busy,
    Params,
    Internal,
    Server(i32),
}
impl From<i32> for Code {
    fn from(n: i32) -> Self {
        match n {
            -32700 => Self::Parse,
            -32007 => Self::Limit,
            -32600 => Self::Request,
            -32601 => Self::Method,
            -32602 => Self::Params,
            -32603 => Self::Internal,
            other => Self::Server(other),
        }
    }
}
#[derive(Debug)]
struct SizeError {
    code: Code,
    message: Cow<'static, str>,
    data: Option<Cow<'static, serde_json::value::RawValue>>,
}
impl std::fmt::Display for SizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for SizeError {}
#[inline(never)]
fn owned<T: serde_core::Serialize>(code: i32, message: impl Into<String>, data: Option<T>) -> SizeError {
    let data = data.and_then(|v| serde_json::value::to_raw_value(&v).ok());
    SizeError {
        code: code.into(),
        message: Cow::Owned(message.into()),
        data: data.map(Cow::Owned),
    }
}

// The outer comparison is in scope, the set lookup implementation is not.
impl<T: std::hash::Hash + Eq> FilterSet<T> {
    #[inline(never)]
    fn contains(&self, key: &T) -> bool {
        self.set.contains(key)
    }
}
impl Filter {
    #[inline(never)]
    fn matches(&self, entry: &Entry) -> bool {
        let address = entry.address;
        if !self.addresses.set.is_empty() && !self.addresses.contains(&address) {
            return false;
        }
        let mut topics = entry.topics.iter();
        for set in &self.topics {
            match topics.next() {
                Some(topic) if !set.set.is_empty() && !set.contains(topic) => return false,
                None if !set.set.is_empty() => return false,
                _ => {}
            }
        }
        topics.next().is_none()
    }
}
const LIMIT: usize = 1 << 20;

#[inline(never)]
fn collect(
    out: &mut Vec<Log>,
    budget: &mut usize,
    filter: &Filter,
    block: &Block,
    receipts: &[Receipt],
    removed: bool,
) -> Result<(), RangeReadError> {
    let number = block.number;
    let hash = block.hash();
    let filter_hash = hash;
    let timestamp = block.timestamp;
    match &filter.bounds {
        Bounds::Hash(want) => {
            if *want != filter_hash {
                return Ok(());
            }
        }
        Bounds::Range { from, to } => {
            let lower = match from {
                Some(Tag::Number(n)) => *n <= number,
                _ => true,
            };
            let upper = match to {
                Some(Tag::Number(n)) => *n >= number,
                Some(Tag::Earliest) => false,
                _ => true,
            };
            if !(lower & upper) {
                return Ok(());
            }
        }
    }
    let mut index = 0u64;
    for (i, receipt) in receipts.iter().enumerate() {
        let mut tx_hash = None;
        for log in &receipt.logs {
            if filter.matches(log) {
                let cost = log
                    .data
                    .len()
                    .saturating_mul(2)
                    .saturating_add(256)
                    .saturating_add(log.topics.len().saturating_mul(66));
                let Some(left) = budget.checked_sub(cost) else {
                    let error = owned(
                        -32008,
                        "Response is too big",
                        Some(format!("Exceeded max limit of {LIMIT}")),
                    );
                    return Err(RangeReadError::Oversize(Box::new(error)));
                };
                *budget = left;
                if tx_hash.is_none() {
                    tx_hash = block.transactions.get(i).map(|tx| *tx.hash());
                }
                out.push(Log {
                    inner: log.clone(),
                    block_hash: Some(hash),
                    block_number: Some(number),
                    block_timestamp: Some(timestamp),
                    transaction_hash: tx_hash,
                    transaction_index: Some(i as u64),
                    log_index: Some(index),
                    removed,
                });
            }
            index = index.saturating_add(1);
        }
    }
    Ok(())
}

const _: () = {
    assert!(std::mem::offset_of!(Entry, data) == 24);
    assert!(std::mem::offset_of!(Entry, address) == 56);
    assert!(std::mem::offset_of!(Log, inner) == 64);
    assert!(std::mem::offset_of!(Log, removed) == 210);
    assert!(std::mem::offset_of!(Filter, addresses) == 40);
    assert!(std::mem::offset_of!(Filter, topics) == 112);
    assert!(std::mem::offset_of!(Block, number) == 0x220);
    assert!(std::mem::offset_of!(Block, timestamp) == 0x238);
    assert!(size_of::<Receipt>() == 40);
    assert!(size_of::<Entry>() == 80);
    assert!(size_of::<Log>() == 216);
    assert!(size_of::<Transaction>() == 336);
    assert!(size_of::<SizeError>() == 56);
    assert!(std::mem::offset_of!(Block, cached) == 0x300);
    assert!(std::mem::offset_of!(Block, transactions) == 0x330);
};
// Retain the entry point, the constructor and its drop boundary for static inspection.
fn main() {
    std::hint::black_box(
        std::ptr::drop_in_place::<Result<Box<serde_json::value::RawValue>, serde_json::Error>> as *const (),
    );
    std::hint::black_box(collect as *const ());
    std::hint::black_box(owned::<String> as fn(i32, &'static str, Option<String>) -> SizeError);
}
