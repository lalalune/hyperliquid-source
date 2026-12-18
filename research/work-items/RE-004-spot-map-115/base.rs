#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Buffer = Option<Vec<[u64; 4]>>;

#[repr(u64)]
pub enum Sub {
    A([u64; 4], Buffer, [u64; 9]),
    B([u64; 4], Buffer, [u64; 9]),
}

#[repr(C)]
pub struct Rec {
    pub balance: Option<[u64; 2]>,
    pub start: [u64; 4],
    pub fields: Fields,
    pub end: [u64; 10],
}

pub struct Fields {
    pub first: Buffer,
    pub extra: Option<Sub>,
}

impl Rec {
    pub fn set(&mut self, pair: [u64; 2]) {
        self.balance = Some(pair);
    }
}

#[repr(C)]
pub struct Token {
    pub prefix: [u64; 9],
    pub size_decimals: u8,
    pub wei_decimals: u8,
    pub rest: [u8; 270],
}

#[repr(C)]
pub struct Meta<'a> {
    pub prefix: [u64; 4],
    pub tokens: &'a [Token],
}

// Checked factor as in RE-004-node115-stream-e1-byte-matches.
impl Token {
    fn factor(&self) -> Option<u64> {
        let places = self.wei_decimals.checked_sub(self.size_decimals)?;
        10u64.checked_pow(places.into())
    }
}

#[inline(never)]
#[no_mangle]
pub fn checked_sz_to_wei(meta: &Meta, index: usize, size: u64) -> Option<u64> {
    let t = meta.tokens.get(index).unwrap();
    size.checked_mul(t.factor().unwrap())
}
