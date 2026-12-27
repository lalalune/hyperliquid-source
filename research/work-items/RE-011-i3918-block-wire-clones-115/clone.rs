// RE-011 #3918. Append after the layout definitions and allocator in
// RE-011-evm-block-vectors-3da0cd0/probe.rs. MIT.
#[derive(Clone, Copy)]
pub struct Withdrawal {
    index: u64,
    validator_index: u64,
    address: Address,
    amount: u64,
}

struct Withdrawals(Vec<Withdrawal>);

impl Clone for Withdrawals {
    #[inline(always)]
    fn clone(&self) -> Self {
        // SAFETY: Vec cannot own more than isize::MAX bytes and this is
        // a 48-byte element. Propagate the bound to the allocation site.
        #[cfg(not(recheck_length))]
        unsafe {
            std::hint::assert_unchecked(
                self.0.len() <= isize::MAX as usize / size_of::<Withdrawal>(),
            );
        }
        Self(self.0.clone())
    }
}

#[derive(Clone)]
pub struct Body {
    txs: Vec<Tx>,
    ommers: Vec<Header>,
    withdrawals: Option<Withdrawals>,
}

pub struct Cached {
    hash: once_cell::sync::OnceCell<B256>,
    header: Header,
}

impl Clone for Cached {
    #[inline(always)]
    fn clone(&self) -> Self {
        let hash = self.hash.clone();
        Self {
            header: copy_header(&self.header),
            hash,
        }
    }
}

#[inline(never)]
fn copy_header(h: &Header) -> Header {
    h.clone()
}

#[derive(Clone)]
pub struct Block {
    header: Cached,
    body: Body,
}

#[inline(never)]
fn copy_block(x: &Block) -> Block {
    Block {
        header: x.header.clone(),
        body: x.body.clone(),
    }
}

// A caller preserves the internal Rust ABI of copy_block. Retain the
// Vec methods separately so they remain distinct call destinations.
#[inline(never)]
fn wrapper(x: &Block) -> Block {
    let b = copy_block(x);
    std::hint::black_box(&b);
    b
}

fn main() {
    std::hint::black_box(AccessList::clone as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Vec<Tx>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Vec<Header>> as *const ());
    std::hint::black_box(Vec::<Header>::clone as *const ());
    std::hint::black_box(Vec::<Tx>::clone as *const ());
    std::hint::black_box(wrapper as *const ());
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Block>() == 0x378);
    assert!(size_of::<Header>() == 0x300);
    assert!(size_of::<Tx>() == 336);
    assert!(size_of::<Withdrawal>() == 48);
    assert!(offset_of!(Header, extra_data) == 0x40);
    assert!(offset_of!(Header, logs_bloom) == 0x100);
    assert!(offset_of!(Block, header.hash) == 0x300);
    assert!(offset_of!(Block, body.txs) == 0x330);
    assert!(offset_of!(Block, body.ommers) == 0x348);
    assert!(offset_of!(Block, body.withdrawals) == 0x360);
    assert!(offset_of!(InnerBytes, vtable) == 0);
    assert!(offset_of!(InnerBytes, data) == 24);
    assert!(offset_of!(Vtable, clone) == 0);
    assert!(offset_of!(Vtable, drop) == 32);
};
