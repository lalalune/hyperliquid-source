// MIT. Field order from RE-011-alt-evm-decoders, harness/l/src/lib.rs.
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: Address,
    pub amount: u64,
}

pub struct Withdrawals(pub Vec<Withdrawal>);

pub struct BlockBodyWire {
    pub transactions: Vec<SignedWire>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Withdrawals>,
}

const _: () = {
    assert!(size_of::<SignedWire>() == 304);
    assert!(size_of::<Header>() == 768);
    assert!(size_of::<Withdrawal>() == 48);
    assert!(size_of::<BlockBodyWire>() == 72);
};

#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<BlockBodyWire> as *const ());
}
