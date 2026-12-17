use roles::Role;
pub struct Address(pub [u8; 20]);
impl Clone for Address {
    fn clone(&self) -> Self {
        let mut b = [0; 20];
        b.copy_from_slice(&self.0);
        Self(b)
    }
}
#[derive(Clone)]
pub struct H(pub [u8; 32]);
#[global_allocator]
static J: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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
pub type Src = [u64; 18];
type T0 = (String, (Address,), bool, u64);
type T1 = (String, u64, u64);
type T5 = (String, Address, Address, u64, u64);
type T6 = (String, [u64; 4], Vec<Address>, Vec<Address>, Vec<[u64; 4]>, u64);
type T7 = (String, Vec<H>, u64);
unsafe extern "Rust" {
    safe fn convert(src: &Src) -> Set;
    safe fn enc0(t: T0) -> Vec<u8>;
    safe fn enc1(t: T1) -> Vec<u8>;
    safe fn enc5(t: T5) -> Vec<u8>;
    safe fn enc6(t: T6) -> Vec<u8>;
    safe fn enc7(t: T7) -> Vec<u8>;
    safe fn update_digest(set: &Set) -> [u8; 32];
    safe fn absorb(k: &mut Sponge, buf: &[u8]);
    safe fn finalize(k: Sponge, out: &mut [u8]);
}
pub trait Abi {
    fn abi(self) -> Vec<u8>;
}
impl Abi for T0 { fn abi(self) -> Vec<u8> { enc0(self) } }
impl Abi for T1 { fn abi(self) -> Vec<u8> { enc1(self) } }
impl Abi for T5 { fn abi(self) -> Vec<u8> { enc5(self) } }
impl Abi for T6 { fn abi(self) -> Vec<u8> { enc6(self) } }
impl Abi for T7 { fn abi(self) -> Vec<u8> { enc7(self) } }
#[inline(never)]
fn encode<T: Abi>(t: T) -> Vec<u8> {
    t.abi()
}
#[inline(never)]
pub fn update(src: &Src) -> [u8; 32] {
    update_digest(&convert(src))
}
pub struct Keccak {
    state: Sponge,
}
impl Keccak {
    #[inline]
    fn v256() -> Keccak {
        Keccak { state: Sponge { state: [0; 25], offset: 0, rate: 136, delim: 1, phase: false } }
    }
    #[inline]
    fn update(&mut self, input: &[u8]) {
        absorb(&mut self.state, input)
    }
    #[inline]
    fn finalize(self, output: &mut [u8]) {
        finalize(self.state, output)
    }
}
#[inline]
pub fn keccak256<T: AsRef<[u8]>>(bytes: T) -> [u8; 32] {
    let mut output = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes.as_ref());
    hasher.finalize(&mut output);
    output
}
#[inline]
fn abi_hash<T: Abi>(t: T) -> [u8; 32] {
    keccak256(encode(t))
}
pub enum Req {
    Modify { role: Role, user: Address, is_add: bool, nonce: u64 },
    ChangeDisputePeriodSeconds { value: u64, nonce: u64 },
    ChangeBlockDurationMillis { value: u64, nonce: u64 },
    ChangeLockerThreshold { value: u64, nonce: u64 },
    UpdateValidatorSet(Src),
    RequestWithdrawal { user: Address, destination: Address, usd: u64, nonce: u64 },
    Unlock { nonce: u64, set: Src },
    InvalidateWithdrawals { nonce: u64, hashes: Vec<H> },
}
impl Req {
    #[inline(never)]
    pub fn hash(&self) -> [u8; 32] {
        match *self {
            Req::Modify { role, ref user, is_add, nonce } => {
                abi_hash((format!("modify{}", { role }), (user.clone(),), is_add, nonce))
            }
            Req::ChangeDisputePeriodSeconds { value, nonce } => {
                abi_hash(("changeDisputePeriodSeconds".to_string(), value, nonce))
            }
            Req::ChangeBlockDurationMillis { value, nonce } => {
                abi_hash(("changeBlockDurationMillis".to_string(), value, nonce))
            }
            Req::ChangeLockerThreshold { value, nonce } => {
                abi_hash(("changeLockerThreshold".to_string(), value, nonce))
            }
            Req::UpdateValidatorSet(ref src) => update(src),
            Req::RequestWithdrawal { ref user, ref destination, usd, nonce } => abi_hash((
                "requestWithdrawal".to_string(),
                user.clone(),
                destination.clone(),
                usd,
                nonce,
            )),
            Req::Unlock { nonce, ref set } => {
                let Set { epoch, hot, cold, powers } = convert(set);
                abi_hash(("unlock".to_string(), epoch, hot, cold, powers, nonce))
            }
            Req::InvalidateWithdrawals { nonce, ref hashes } => {
                abi_hash(("invalidateWithdrawals".to_string(), hashes.clone(), nonce))
            }
        }
    }
}
#[no_mangle]
pub fn pin() -> fn(&Req) -> [u8; 32] {
    Req::hash
}
