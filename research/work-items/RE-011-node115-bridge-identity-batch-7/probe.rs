pub struct Address(pub [u8; 20]);
impl Clone for Address {
    fn clone(&self) -> Self {
        let mut b = [0; 20];
        b.copy_from_slice(&self.0);
        Self(b)
    }
}
#[global_allocator]
static J: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone)]
pub struct Set {
    pub hot: Vec<Address>,
    pub cold: Vec<Address>,
    pub powers: Vec<[u64; 4]>,
    pub epoch: [u64; 4],
}
#[repr(C)]
pub struct Sponge {
    state: [u64; 25],
    offset: usize,
    rate: usize,
    delim: u8,
    phase: bool,
}

type Tuple = (String, [u64; 4], Vec<Address>, Vec<Address>, Vec<[u64; 4]>);
unsafe extern "Rust" {
    safe fn convert(src: &[u8; 144]) -> Set;
    safe fn encode_abi(set: Tuple) -> Vec<u8>;
    safe fn absorb(k: &mut Sponge, buf: &[u8]);
    safe fn finalize(k: Sponge, out: &mut [u8]);
}
#[inline(never)]
fn encode(t: Tuple) -> Vec<u8> {
    encode_abi(t)
}
#[inline(never)]
pub fn digest(set: &Set) -> [u8; 32] {
    let Set {
        hot,
        cold,
        powers,
        epoch,
    } = set.clone();
    hash(encode((
        "updateValidatorSet".to_string(),
        epoch,
        hot,
        cold,
        powers,
    )))
}
#[no_mangle]
pub fn update(src: &[u8; 144]) -> [u8; 32] {
    digest(&convert(src))
}
#[inline(always)]
fn hash(v: Vec<u8>) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut k = Sponge {
        state: [0; 25],
        offset: 0,
        rate: 136,
        delim: 1,
        phase: false,
    };
    absorb(&mut k, &v);
    finalize(k, &mut out);
    out
}

#[no_mangle]
pub fn pin() -> fn(&Set) -> [u8; 32] {
    digest
}
