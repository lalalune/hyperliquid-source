// MIT. Node #115 0x2384b20: clone of a sealed block (cached hash, header, transactions, ommers,
// optional withdrawals). `Header` and `Tx` are opaque: only size, alignment and one `Bytes` are modelled.
mod ballast;
#[cfg(not(feature = "run"))]
mod jem_shim;

use bytes::Bytes;
use once_cell::sync::OnceCell;
use std::hint::black_box;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct B256([u8; 32]);

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: Address,
    pub amount: u64,
}

#[repr(C)]
pub struct Tx([u128; 19], Bytes);
impl Clone for Tx {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self(self.0, self.1.clone())
    }
}

#[repr(C, align(8))]
pub struct Header([u64; 8], Bytes, [u64; 84]);
impl Clone for Header {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self(self.0, self.1.clone(), self.2)
    }
}

#[derive(Clone)]
pub struct Sealed<H> {
    hash: OnceCell<B256>,
    header: H,
}

#[derive(Clone)]
pub struct Withdrawals(Vec<Withdrawal>);

#[derive(Clone)]
pub struct Body<T, H> {
    transactions: Vec<T>,
    ommers: Vec<H>,
    withdrawals: Option<Withdrawals>,
}

#[derive(Clone)]
#[repr(C)]
pub struct SealedBlock<T, H> {
    header: Sealed<H>,
    body: Body<T, H>,
}
type Block = SealedBlock<Tx, Header>;

// Several users keep the clone out of line, as in the node.
#[inline(never)]
fn user_a(block: &Block) {
    black_box(block.clone());
}
#[inline(never)]
fn user_b(block: &Block, n: &mut u64) {
    *n += 1;
    black_box(block.clone());
}
#[inline(never)]
fn user_c(block: &Block) -> Block {
    block.clone()
}

#[cfg(feature = "run")]
fn check() {
    let header = |x: u64| Header([x; 8], Bytes::from(vec![x as u8; 40]), [x + 1; 84]);
    let same = |a: &Header, b: &Header| a.0 == b.0 && a.1 == b.1 && a.2 == b.2;
    let row = |i: u64| Withdrawal { index: i, validator_index: i + 1, address: Address([i as u8; 20]), amount: i + 2 };
    for sealed in [false, true] {
        for n in [0u64, 1, 3] {
            for withdrawals in [None, Some(0u64), Some(2)] {
                let block = Block {
                    header: Sealed { hash: if sealed { OnceCell::with_value(B256([9; 32])) } else { OnceCell::new() }, header: header(5) },
                    body: Body {
                        transactions: (0..n).map(|i| Tx([i as u128; 19], Bytes::from(vec![i as u8; 33]))).collect(),
                        ommers: (0..n).map(header).collect(),
                        withdrawals: withdrawals.map(|count| Withdrawals((0..count).map(row).collect())),
                    },
                };
                let copy = black_box(user_c as fn(&Block) -> Block)(&block);
                let (a, b) = (&block.body, &copy.body);
                let equal = block.header.hash.get() == copy.header.hash.get()
                    && same(&block.header.header, &copy.header.header)
                    && a.transactions.len() == b.transactions.len()
                    && a.transactions.iter().zip(&b.transactions).all(|(x, y)| x.0 == y.0 && x.1 == y.1)
                    && a.ommers.len() == b.ommers.len()
                    && a.ommers.iter().zip(&b.ommers).all(|(x, y)| same(x, y))
                    && a.withdrawals.as_ref().map(|w| &w.0) == b.withdrawals.as_ref().map(|w| &w.0);
                println!("{sealed} {n} {} {equal}", withdrawals.map_or(-1, |count| count as i64));
            }
        }
    }
}

fn main() {
    ballast::cells();
    black_box(user_a as *const ());
    black_box(user_b as *const ());
    black_box(user_c as *const ());
    black_box(Vec::<Tx>::clone as *const ());
    black_box(Vec::<Header>::clone as *const ());
    black_box(<[Tx]>::to_vec as *const ());
    black_box(<[Header]>::to_vec as *const ());
    #[cfg(feature = "run")]
    check();
}
