//! Owners whose vote signature recovers to their registered signer (#115 0x561b550 is the filter of the collection).
use base::{error::Error, *};

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[repr(C)]
pub struct Message {
    height: u64,
    hash: [u8; 32],
}
impl Wire for Message {
    #[inline(never)]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.hash);
    }
}
pub struct HashVote {
    height: u64,
    hash: [u8; 32],
    signature: Signature,
}
impl HashVote {
    fn check(&self, signer: Address) -> Result<(), Error> {
        let message = Message {
            height: self.height,
            hash: self.hash,
        };
        let hash = rmp_blake3(&message);
        let got = self.signature.recover(hash).map_err(Error::E126)?;
        if got == signer { Ok(()) } else { Err(Error::E302) }
    }
}
pub fn valid_owners(
    rows: L1Map<Address, Signature>,
    signers: &L1Map<Address, Address>,
    height: u64,
    hash: [u8; 32],
) -> Vec<Address> {
    rows.into_iter()
        .filter_map(|(owner, signature)| {
            let signer = signers.get(&owner)?;
            HashVote {
                height,
                hash,
                signature,
            }
            .check(*signer)
            .ok()?;
            Some(owner)
        })
        .collect()
}
pub fn other(e: Error, f: Vec<Error>) {
    drop(e);
    drop(f)
}
pub fn check_one(v: &HashVote, s: Address) -> bool {
    v.check(s).is_ok()
}
pub fn digest(v: &Message) -> [u8; 32] {
    rmp_blake3(v)
}

pub static USERS: (
    fn(L1Map<Address, Signature>, &L1Map<Address, Address>, u64, [u8; 32]) -> Vec<Address>,
    fn(Error, Vec<Error>),
    fn(&HashVote, Address) -> bool,
    fn(&Message) -> [u8; 32],
) = (valid_owners, other, check_one, digest);
