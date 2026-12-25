// MIT. Included from the generated evm_rpc/src/evm_store.rs.
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

pub type Extra17 = std::net::IpAddr;
pub type E32 = ReaderError;

#[repr(C)]
pub struct Store {
    pad: [u64; 10],
    reader: Reader,
}

// Replace only the underlying database access. No physical database in this build.
#[cfg(not(test))]
#[inline(never)]
fn lookup(reader: &Reader, height: u64) -> Result<Block, InvalidBlockHeight> {
    std::hint::black_box(reader);
    std::hint::black_box(Ok(Block::A([height; 123])))
}

pub async fn other_fetch(store: &Store) -> usize {
    match block(store.reader.clone(), 4, Extra17::from([0; 4])).await {
        Ok(_) => 1,
        Err(_) => 7,
    }
}

fn store(flag: u8) -> Store {
    Store {
        pad: [0; 10],
        reader: Reader {
            bytes: vec![1, 2, 3],
            db: owned::database(),
            flag,
        },
    }
}

fn main() {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let store = store(1);
    let tag = std::hint::black_box(BlockTag::Number(5));
    let r = drive(caller_a(&store, tag))
        + drive(caller_b(&store, tag))
        + drive(caller_c(&store, tag))
        + drive(other_fetch(&store));
    std::hint::black_box(r);
}
