#![forbid(unsafe_code)]
use alloy_primitives::{Address, Bytes, Log, TxKind, B256, U256};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Follow the transaction wire format after conversion at 0x176b400.
// The destructor checks ownership and element strides, not field contents.
pub struct AccessListItem {
    pub address: Address,
    pub keys: Vec<B256>,
}
type AccessList = Vec<AccessListItem>;
#[derive(Default)]
pub struct AuthorizationRow {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

#[derive(Default)]
pub struct Legacy {
    pub chain: Option<u64>,
    pub nonce: u64,
    pub price: u128,
    pub gas: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}

#[derive(Default)]
pub struct Access {
    pub chain: u64,
    pub nonce: u64,
    pub price: u128,
    pub gas: u64,
    pub to: TxKind,
    pub value: U256,
    pub list: AccessList,
    pub input: Bytes,
}

#[derive(Default)]
pub struct Dynamic {
    pub chain: u64,
    pub nonce: u64,
    pub gas: u64,
    pub fee: u128,
    pub tip: u128,
    pub to: TxKind,
    pub value: U256,
    pub list: AccessList,
    pub input: Bytes,
}

#[derive(Default)]
pub struct Blob {
    pub chain: u64,
    pub nonce: u64,
    pub gas: u64,
    pub fee: u128,
    pub tip: u128,
    pub to: Address,
    pub value: U256,
    pub list: AccessList,
    pub hashes: Vec<B256>,
    pub blob_fee: u128,
    pub input: Bytes,
}

#[derive(Default)]
pub struct Delegated {
    pub chain: u64,
    pub nonce: u64,
    pub gas: u64,
    pub fee: u128,
    pub tip: u128,
    pub to: Address,
    pub value: U256,
    pub list: AccessList,
    pub authorizations: Vec<AuthorizationRow>,
    pub input: Bytes,
}

pub enum Wire {
    Legacy(Legacy),
    Access(Access),
    Dynamic(Dynamic),
    Blob(Blob),
    Delegated(Delegated),
}

pub enum TxType {
    Legacy,
    Access,
    Dynamic,
    Blob,
    Delegated,
}

pub struct Receipt {
    pub tx_type: TxType,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
}

pub struct SystemRow {
    pub tx: Wire,
    pub receipt: Option<Receipt>,
    pub from: Option<Address>,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<SystemRow>() == 288);
    assert!(size_of::<Wire>() == 224);
    assert!(size_of::<Option<Receipt>>() == 40);
    assert!(size_of::<Log>() == 80);
    assert!(size_of::<AccessListItem>() == 48);
    assert!(size_of::<AuthorizationRow>() == 128);
    assert!(offset_of!(SystemRow, tx) == 0);
    assert!(offset_of!(SystemRow, receipt) == 224);
    assert!(offset_of!(SystemRow, from) == 264);
    assert!(offset_of!(Receipt, logs) == 0);
};

fn main() {
    black_box(std::ptr::drop_in_place::<SystemRow> as unsafe fn(*mut SystemRow));
    black_box(std::ptr::drop_in_place::<Log> as unsafe fn(*mut Log));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct Payload(Arc<AtomicUsize>);
    impl AsRef<[u8]> for Payload {
        fn as_ref(&self) -> &[u8] {
            &[1, 2, 3, 4]
        }
    }
    impl Drop for Payload {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn release_input_and_log_data_once() {
        for tag in 0..5 {
            for log_count in [None, Some(0), Some(3)] {
                let count = Arc::new(AtomicUsize::new(0));
                let data = || Bytes::from(bytes::Bytes::from_owner(Payload(count.clone())));
                let input = data();
                let list = vec![AccessListItem {
                    address: Address::ZERO,
                    keys: vec![B256::ZERO, B256::repeat_byte(1)],
                }];
                let (tx, tx_type) = match tag {
                    0 => (
                        Wire::Legacy(Legacy {
                            input,
                            ..Default::default()
                        }),
                        TxType::Legacy,
                    ),
                    1 => (
                        Wire::Access(Access {
                            input,
                            list,
                            ..Default::default()
                        }),
                        TxType::Access,
                    ),
                    2 => (
                        Wire::Dynamic(Dynamic {
                            input,
                            list,
                            ..Default::default()
                        }),
                        TxType::Dynamic,
                    ),
                    3 => (
                        Wire::Blob(Blob {
                            input,
                            list,
                            hashes: vec![B256::ZERO],
                            ..Default::default()
                        }),
                        TxType::Blob,
                    ),
                    _ => (
                        Wire::Delegated(Delegated {
                            input,
                            list,
                            authorizations: vec![Default::default()],
                            ..Default::default()
                        }),
                        TxType::Delegated,
                    ),
                };
                let receipt = log_count.map(|n| Receipt {
                    tx_type,
                    success: true,
                    cumulative_gas_used: 1,
                    logs: (0..n)
                        .map(|_| Log::new(Address::ZERO, vec![B256::ZERO], data()).unwrap())
                        .collect(),
                });
                let row = SystemRow {
                    tx,
                    receipt,
                    from: Some(Address::ZERO),
                };
                assert_eq!(count.load(Ordering::Relaxed), 0);
                drop(row);
                assert_eq!(count.load(Ordering::Relaxed), 1 + log_count.unwrap_or(0));
            }
        }
    }
}
