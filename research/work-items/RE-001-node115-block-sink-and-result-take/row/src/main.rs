//! MIT. Node-side archive row cleanup, layout model: roots.rs of RE-011-evm-archive-row-drop-230e6e0 with four drop roots removed and `sink` added.
#![allow(dead_code)]
use hlevm::{BlockBody, EvmBlock};
use rethp::{Bytes, TransactionWire};
use std::{
    collections::{BTreeMap, VecDeque},
    ptr::drop_in_place as drop,
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Address = [u8; 20];
use receipts::*;
mod receipts {
    use super::*;
    pub struct Log {
        pub address: Address,
        pub topics: Vec<[u8; 32]>,
        pub data: Bytes,
    }
    pub struct Receipt {
        pub ty: u8,
        pub success: bool,
        pub gas: u64,
        pub logs: Vec<Log>,
    }
}
use sys::*;
mod sys {
    use super::*;
    pub struct SystemTx {
        pub tx: TransactionWire,
        pub receipt: Option<Receipt>,
        pub from: Option<Address>,
    }
}
use maps::*;
mod maps {
    use super::*;
    pub struct Input {
        pub payload: Bytes,
        pub gas_limit: u64,
    }
    pub enum Output {
        Ok { gas_used: u64, bytes: Bytes },
        OutOfGas,
        Error,
        UnexpectedError,
    }
    pub enum Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub type Inner = Map<Input, Output>;
    pub type Calls = Map<Address, Inner>;
}
/// Keep element destruction separate from the allocation release, including
/// when a destructor unwinds. The inner Vec owns only the backing allocation.
#[repr(transparent)]
pub struct Entries<T>(Vec<std::mem::ManuallyDrop<T>>);
impl<T> Drop for Entries<T> {
    #[inline(never)]
    fn drop(&mut self) {
        let items =
            std::ptr::slice_from_raw_parts_mut(self.0.as_mut_ptr().cast::<T>(), self.0.len());
        // SAFETY: ManuallyDrop has the layout of T. All live slots are
        // initialized and exclusively owned. Vec does not drop T a second time.
        unsafe { std::ptr::drop_in_place(items) }
    }
}

use rows::*;
mod rows {
    use super::*;
    #[repr(C)]
    pub struct BlockAndReceipts {
        pub block: EvmBlock,
        pub receipts: Vec<Receipt>,
        pub system_txs: Entries<SystemTx>,
        pub calls: Calls,
        pub highest: Option<Address>,
    }
}
const _: () = {
    assert!(size_of::<BlockAndReceipts>() == 0x3e0);
    assert!(std::mem::offset_of!(BlockAndReceipts, receipts) == 0x378);
    assert!(std::mem::offset_of!(BlockAndReceipts, system_txs) == 0x390);
    assert!(std::mem::offset_of!(BlockAndReceipts, calls) == 0x3a8);
    assert!(size_of::<Receipt>() == 40);
    assert!(size_of::<Log>() == 80);
    assert!(size_of::<SystemTx>() == 288);
    assert!(std::mem::offset_of!(SystemTx, receipt) == 224);
    assert!(size_of::<(Address, Inner)>() == 56);
};
#[repr(C)]
pub struct Failure {
    pub id: std::num::NonZeroU64,
    pub payload: Option<Box<dyn std::any::Any + Send>>,
}
type PollRows = std::task::Poll<Result<Vec<BlockAndReceipts>, Failure>>;
fn main() {
    std::hint::black_box([
        drop::<Vec<rethp::TransactionSigned>> as *const (),
        drop::<Vec<rethp::Header>> as *const (),
        drop::<SystemTx> as *const (),
        drop::<[(Input, Output)]> as *const (),
        drop::<BlockBody> as *const (),
        drop::<Vec<Receipt>> as *const (),
        drop::<Entries<SystemTx>> as *const (),
        drop::<Receipt> as *const (),
        drop::<TransactionWire> as *const (),
        drop::<std::collections::btree_map::IntoIter<Input, Output>> as *const (),
        drop::<Calls> as *const (),
        drop::<[(Address, Inner)]> as *const (),
        drop::<std::collections::btree_map::IntoIter<Address, Inner>> as *const (),
    ]);
}
/// 0x3fbb420 takes the row as its second argument and releases it without reading the first one.
pub mod sink {
    pub struct Sink(pub u64);
    impl Sink { pub fn skip(&mut self, _row: super::BlockAndReceipts) {} }
    #[no_mangle]
    pub static SKIP: fn(&mut Sink, super::BlockAndReceipts) = Sink::skip;
}
