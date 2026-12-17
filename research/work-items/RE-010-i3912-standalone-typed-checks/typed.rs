#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::cell::Cell;
type Address = [u8; 20];
type Digest = [u8; 32];

#[repr(C)]
pub struct Context {
    expiry: u64,
    reserved: u64,
    nonce: u64,
    vault: u8,
}

struct Message(String);
pub struct Signature {
    answer: Result<Address, usize>,
    digest: Digest,
}

#[repr(u16)]
pub enum Error {
    First = 0,
    Vault = 21,
    Nonce = 96,
    Recover(usize) = 126,
    Expiry = 144,
    Chain = 147,
    Other([u64; 13]) = 417,
}

thread_local! {
    static TRACE: Cell<(usize, usize, usize)> = const {Cell::new((0, 0, 0))};
}
#[inline(never)]
pub fn curve(sig: &Signature, digest: Digest) -> Result<Address, usize> {
    assert_eq!(sig.digest, digest);
    let (n, a, s) = TRACE.get();
    assert_eq!((n, s), (1, sig as *const Signature as usize));
    TRACE.set((12, a, s));
    sig.answer
}
impl From<Message> for usize {
    fn from(e: Message) -> usize {
        convert(e)
    }
}
#[inline(never)]
#[cold]
fn convert(e: Message) -> usize {
    assert_eq!(e.0, "synthetic preparation error");
    let (n, a, s) = TRACE.get();
    assert_eq!(n, 1);
    TRACE.set((13, a, s));
    std::hint::black_box(0x13579)
}

macro_rules! nonce {
    (copy, $a:ident) => {
        &{ $a.nonce }
    };
    (borrow, $a:ident) => {
        &$a.nonce
    };
}

macro_rules! check {
    ($name:ident, $index:literal, $mode:ident, $num:literal, $marker:literal) => {
        pub mod $name {
            use super::*;

            #[repr(C)]
            pub struct Action {
                prefix: [u64; $num / 8],
                nonce: u64,
                gap: [u8; $marker - $num - 8],
                chain: u8,
                reply: Result<Digest, Message>,
            }

            #[inline(never)]
            fn hash(a: &Action) -> Result<Digest, Message> {
                let (n, addr, s) = TRACE.get();
                assert_eq!((n, addr), (0, a as *const Action as usize));
                TRACE.set((1, addr, s));
                assert_eq!(a.prefix[0], $index);
                match &a.reply {
                    Ok(d) => Ok(*d),
                    Err(m) => Err(Message(m.0.clone())),
                }
            }

            fn recover(a: &Action, sig: &Signature) -> Result<Address, usize> {
                let digest = hash(a)?;
                curve(sig, digest)
            }

            #[inline(never)]
            pub fn $name(
                a: &Action,
                chain: u8,
                ctx: &Context,
                sig: &Signature,
            ) -> Result<Option<Address>, Error> {
                let number = nonce!($mode, a);
                if chain != a.chain {
                    return Err(Error::Chain);
                }
                if ctx.vault & 1 != 0 {
                    return Err(Error::Vault);
                }
                if ctx.nonce != *number {
                    return Err(Error::Nonce);
                }
                if ctx.expiry != 0 {
                    return Err(Error::Expiry);
                }
                recover(a, sig).map_err(Error::Recover).map(Some)
            }

            pub fn exercise() {
                assert_eq!(std::mem::offset_of!(Action, nonce), $num);
                assert_eq!(std::mem::offset_of!(Action, chain), $marker);
                for mask in 0u8..16 {
                    for mode in 0..4 {
                        let digest = std::array::from_fn(|i| $index as u8 + i as u8);
                        let nonce = u64::MAX - $index;
                        let a = Action {
                            prefix: [$index; $num / 8],
                            nonce,
                            gap: [0; $marker - $num - 8],
                            chain: 3,
                            reply: if mode == 1 {
                                Err(Message("synthetic preparation error".into()))
                            } else {
                                Ok(digest)
                            },
                        };
                        let sig = Signature {
                            answer: match mode {
                                2 => Err(0x24680),
                                3 => Ok([0; 20]),
                                _ => Ok(std::array::from_fn(|i| $index as u8 + 19 - i as u8)),
                            },
                            digest,
                        };
                        let ctx = Context {
                            expiry: if mask & 8 != 0 { 1 << 63 } else { 0 },
                            reserved: u64::MAX,
                            nonce: nonce ^ if mask & 4 != 0 { 1 << 63 } else { 0 },
                            vault: 0xfe | ((mask >> 1) & 1),
                        };
                        TRACE.set((
                            0,
                            &a as *const Action as usize,
                            &sig as *const Signature as usize,
                        ));
                        let out = $name(&a, 3 ^ (mask & 1), &ctx, &sig);
                        report($index, mask, mode, out);
                    }
                }
            }
        }
    };
}
fn report(i: u8, mask: u8, mode: u8, out: Result<Option<Address>, Error>) {
    let calls = TRACE.get().0;
    let (tag, value) = match out {
        Ok(Some(a)) => (418, a.iter().map(|b| format!("{b:02x}")).collect()),
        Err(Error::Chain) => (147, String::new()),
        Err(Error::Vault) => (21, String::new()),
        Err(Error::Nonce) => (96, String::new()),
        Err(Error::Expiry) => (144, String::new()),
        Err(Error::Recover(p)) => (126, format!("{p:x}")),
        _ => panic!("unexpected projection"),
    };
    println!("{i} {mask} {mode} {calls} {tag} {value}");
}
