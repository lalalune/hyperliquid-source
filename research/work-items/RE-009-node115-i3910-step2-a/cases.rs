// MIT. Synthetic records only. Observe ownership using the header and log
// payload's terminal callback. No worker runtime or database is needed.
use super::*;
use hlevm::CachedHeader;
use std::cell::{Cell, RefCell};
use std::mem::ManuallyDrop;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicPtr;

thread_local! {
    static DROPPED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static FAIL_AT: Cell<usize> = const { Cell::new(0) };
}

fn trace(id: usize) {
    DROPPED.with_borrow_mut(|v| v.push(id));
    if FAIL_AT.get() == id {
        panic!("synthetic payload {id}");
    }
}

static TABLE: rethp::Vtable = rethp::Vtable {
    clone: |_, _, _| unreachable!(),
    to_vec: |_, _, _| unreachable!(),
    to_mut: |_, _, _| unreachable!(),
    is_unique: |_| unreachable!(),
    drop: |_: &mut AtomicPtr<()>, _, len| trace(len),
};

fn payload(id: usize) -> Bytes {
    rethp::fixture(&TABLE, id)
}

fn header(id: usize, a: Option<u64>) -> rethp::Header {
    rethp::Header {
        a,
        other: [0; 6],
        extra_data: payload(id),
        b: [0; 84],
    }
}

fn receipt(id: usize) -> Receipt {
    Receipt {
        ty: 0,
        success: true,
        gas: 0,
        logs: vec![Log {
            address: [0; 20],
            topics: Vec::new(),
            data: payload(id),
        }],
    }
}

fn system(id: usize, receipt: Option<Receipt>) -> SystemTx {
    SystemTx {
        tx: TransactionWire::Legacy(rethp::TxLegacyWire {
            chain_id: None,
            nonce: 0,
            gas_price: 0,
            gas_limit: 0,
            to: rethp::TxKind::Create,
            value: [0; 4],
            input: payload(id),
        }),
        receipt,
        from: None,
    }
}

fn call(id: usize) -> (Address, Inner) {
    let item = (
        Input {
            payload: payload(id),
            gas_limit: 0,
        },
        Output::OutOfGas,
    );
    ([id as u8; 20], Map::Small(VecDeque::from([item])))
}

fn row(a: Option<u64>, populated: bool, tree: bool) -> BlockAndReceipts {
    let mut row = BlockAndReceipts {
        block: EvmBlock {
            header: CachedHeader::new(header(1, a), [0; 32]),
            body: BlockBody {
                transactions: Vec::new(),
                ommers: Vec::new(),
                withdrawals: None,
            },
        },
        receipts: Vec::new(),
        system_txs: Vec::new(),
        calls: if tree {
            Map::Large(BTreeMap::new())
        } else {
            Map::Small(VecDeque::new())
        },
        highest: None,
    };
    if populated {
        row.block.body.ommers.push(header(2, None));
        row.receipts.extend([receipt(3), receipt(4)]);
        row.system_txs
            .extend([system(5, None), system(6, Some(receipt(7)))]);
        row.calls = if tree {
            Map::Large(BTreeMap::from([call(9), call(8)]))
        } else {
            let mut q = VecDeque::with_capacity(2);
            q.push_front(call(8));
            q.push_back(call(9));
            assert_eq!(q.as_slices().1.len(), 1);
            Map::Small(q)
        };
    }
    row
}

fn exercise(point: Point, fail_at: usize, expected: &[usize]) {
    FAIL_AT.set(fail_at);
    let mut owned = ManuallyDrop::new(point);
    // SAFETY: one drop of the initialized Result, no reuse on either exit.
    let result = catch_unwind(AssertUnwindSafe(|| unsafe { POINT(&mut *owned) }));
    FAIL_AT.set(0);
    assert_eq!(result.is_err(), fail_at != 0);
    assert_eq!(DROPPED.take(), expected);
}

#[test]
fn ring_and_tree_ownership() {
    for tree in [false, true] {
        exercise(Ok(row(None, false, tree)), 0, &[1]);
        for fail_at in 0..=9 {
            exercise(
                Ok(row(Some(u64::MAX), true, tree)),
                fail_at,
                &[1, 2, 3, 4, 5, 6, 7, 8, 9],
            );
        }
    }
}

#[derive(Debug)]
struct Cause;
impl std::fmt::Display for Cause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("synthetic join")
    }
}
impl std::error::Error for Cause {}
impl Drop for Cause {
    fn drop(&mut self) {
        trace(10);
    }
}

#[test]
fn five_error_variants() {
    use ReaderError::*;
    exercise(Err(InvalidHeight(0)), 0, &[]);
    exercise(Err(DailyLimit(u64::MAX)), 0, &[]);
    exercise(Err(Join(anyhow::Error::new(Cause))), 0, &[10]);
    for s in [String::new(), String::from("sample")] {
        exercise(Err(RocksDb(s.clone())), 0, &[]);
        exercise(Err(Decode(s)), 0, &[]);
    }
}
