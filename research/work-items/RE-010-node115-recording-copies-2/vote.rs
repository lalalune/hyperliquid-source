//! The vote wrappers of RE-010-node115-digest-votes. The node has one hash and one tracker
//! function per vote kind, so both are generic here.
#![forbid(unsafe_code)]
use std::hint::black_box;
type Address = [u8; 20];
type Digest = [u8; 32];
#[repr(C)]
pub struct Vote {
    digest: Digest,
    height: u64,
    signature: [u8; 65],
}
#[repr(C)]
pub struct Context {
    header: [u8; 0xb9a],
    chain: u8,
    gap: [u8; 0xd88 - 0xb9b],
    staking: [u64; (0x3d98 - 0xd88) / 8],
    l1: [u64; 23],
    abci: [u64; 23],
    history: [u64; 12],
}
#[repr(C)]
pub struct Input<'a> {
    signature: Option<&'a [u8; 65]>,
    height: u64,
    digest: Digest,
    signer: Address,
}
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Start = 0,
    Signature(usize) = 0x7e,
    Mismatch = 0x12e,
    Height(u64) = 0x154,
    Other([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Reply {
    Empty = 0,
    Vote(bool) = 10,
    Unit = 14,
    Err(Error) = 15,
    Other([u128; 7]) = 16,
}
#[inline(never)]
fn hash<const ABCI: bool>(msg: &(u64, Digest)) -> Digest {
    black_box((ABCI, msg));
    black_box([0; 32])
}
#[inline(never)]
fn tracker<const ABCI: bool>(
    state: &mut [u64; 23],
    mut input: Input,
    chain: u8,
    history: &[u64; 12],
    staking: &[u64; (0x3d98 - 0xd88) / 8],
    header: &[u8; 0xb9a],
) -> Result<bool, Error> {
    black_box((ABCI, state, &mut input, chain, history, staking, header));
    black_box(Ok(true))
}
#[inline(always)]
fn height(n: u64) -> Result<u64, Error> {
    if n < 0xccccccccccccccc {
        Ok(n)
    } else {
        Err(Error::Height(n))
    }
}
#[inline(always)]
fn check<const ABCI: bool>(sig: &[u8; 65], input: &(u64, Digest), user: &Address) -> Result<(), Error> {
    let signer = recovery::recover(sig, &hash::<ABCI>(input)).map_err(Error::Signature)?;
    if &signer != user {
        return Err(Error::Mismatch);
    }
    Ok(())
}
macro_rules! handler {
    ($name:ident,$state:ident,$abci:literal) => {
        impl Context {
            #[inline(always)]
            fn $state(&mut self, vote: &Vote, user: &Address) -> Result<bool, Error> {
                let sig = &vote.signature;
                tracker::<$abci>(
                    &mut self.$state,
                    {
                        let mut i = Input {
                            signature: None,
                            height: vote.height,
                            digest: [0; 32],
                            signer: [0; 20],
                        };
                        i.digest = vote.digest;
                        i.signature = Some(sig);
                        i.signer = *user;
                        i
                    },
                    self.chain,
                    &self.history,
                    &self.staking,
                    &self.header,
                )
            }
        }
        #[inline(never)]
        pub fn $name(vote: &Vote, user: &Address, ex: &mut Context) -> Reply {
            let sig = &vote.signature;
            if let Err(e) = check::<$abci>(sig, &(vote.height, vote.digest), user) {
                return Reply::Err(e);
            }
            if let Err(e) = height(vote.height) {
                return Reply::Err(e);
            }
            let yes = match (|| Ok::<bool, Error>(ex.$state(vote, user)?))() {
                Ok(yes) => yes,
                Err(e) => return Reply::Err(e),
            };
            {
                let mut reply = Reply::Vote(false);
                if let Reply::Vote(v) = &mut reply {
                    *v = yes
                }
                reply
            }
        }
    };
}
handler!(l1vote, l1, false);
handler!(abcivote, abci, true);

fn main() {
    black_box(l1vote as *const ());
    black_box(abcivote as *const ());
}
