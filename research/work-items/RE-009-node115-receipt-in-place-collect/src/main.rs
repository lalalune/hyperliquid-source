//! Harness for alloc::vec::in_place_collect::from_iter_in_place::<Map<IntoIter<ReceiptWire>, Receipt::from>>
//! (node 115 0x3d5ce90) and the drop glue of its InPlaceDstDataSrcBufDrop guard (0x3d55320).
//!
//! ReceiptWire and Receipt are 40-byte records (Vec<Log>, u64 gas, u8 tx type, bool success) with the field set of
//! the EVM receipt wire type; Log is (address, topics, data) with data a bytes::Bytes. The types live in their own
//! module (rtypes) and the three callers in another (rcpt): with codegen-units = 5 the in_place_collect and
//! vec::into_iter instances share a unit, forget_allocation_drop_remaining is inlined and the instance is 673 bytes
//! as in node 115. MIT.
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static G: Jemalloc = Jemalloc;

pub mod rtypes {
    use bytes::Bytes;

    pub struct Log {
        pub address: [u8; 20],
        pub topics: Vec<[u8; 32]>,
        pub data: Bytes,
    }

    #[derive(Clone, Copy)]
    pub enum TxTypeWire { Legacy, Eip2930, Eip1559, Eip4844, Eip7702 }

    #[derive(Clone, Copy)]
    pub enum TxType { Legacy, Eip2930, Eip1559, Eip4844, Eip7702 }

    pub struct ReceiptWire {
        pub tx_type: TxTypeWire,
        pub success: bool,
        pub cumulative_gas_used: u64,
        pub logs: Vec<Log>,
    }

    pub struct Receipt {
        pub tx_type: TxType,
        pub success: bool,
        pub cumulative_gas_used: u64,
        pub logs: Vec<Log>,
    }

    impl From<TxTypeWire> for TxType {
        fn from(t: TxTypeWire) -> Self {
            match t {
                TxTypeWire::Legacy => TxType::Legacy,
                TxTypeWire::Eip2930 => TxType::Eip2930,
                TxTypeWire::Eip1559 => TxType::Eip1559,
                TxTypeWire::Eip4844 => TxType::Eip4844,
                TxTypeWire::Eip7702 => TxType::Eip7702,
            }
        }
    }

    impl From<ReceiptWire> for Receipt {
        fn from(r: ReceiptWire) -> Self {
            Receipt { tx_type: r.tx_type.into(), success: r.success, cumulative_gas_used: r.cumulative_gas_used, logs: r.logs }
        }
    }
}

pub mod rcpt {
    use super::rtypes::*;
    use bytes::Bytes;

    #[inline(never)]
    pub fn f1(v: Vec<ReceiptWire>) -> Vec<Receipt> {
        v.into_iter().map(Receipt::from).collect()
    }

    #[inline(never)]
    pub fn f2(v: Vec<ReceiptWire>, k: usize) -> Vec<Receipt> {
        let mut it = v.into_iter();
        for _ in 0..k {
            drop(it.next());
        }
        it.map(Receipt::from).collect()
    }

    #[inline(never)]
    pub fn f3(v: Vec<ReceiptWire>) -> (usize, Vec<Receipt>) {
        let n = v.len();
        (n, v.into_iter().map(Receipt::from).collect())
    }

    fn plain(n: usize) -> Vec<ReceiptWire> {
        (0..n)
            .map(|i| ReceiptWire { tx_type: TxTypeWire::Legacy, success: false, cumulative_gas_used: i as u64, logs: vec![] })
            .collect()
    }

    pub fn run(n: usize) -> usize {
        let f: fn(Vec<ReceiptWire>) -> Vec<Receipt> = core::hint::black_box(f1);
        let v: Vec<ReceiptWire> = (0..n)
            .map(|i| ReceiptWire {
                tx_type: TxTypeWire::Eip1559,
                success: true,
                cumulative_gas_used: i as u64,
                logs: vec![Log { address: [1; 20], topics: vec![[2; 32]], data: Bytes::from(vec![1u8]) }],
            })
            .collect();
        let r = f(v);
        let r2 = core::hint::black_box(f2)(plain(n), n / 2);
        let r3 = core::hint::black_box(f3)(plain(n));
        r.len() + r[0].logs.len() + r[0].cumulative_gas_used as usize + r2.len() + r3.1.len()
    }
}

fn main() {
    let n = std::env::args().count();
    println!("{}", rcpt::run(n));
}
