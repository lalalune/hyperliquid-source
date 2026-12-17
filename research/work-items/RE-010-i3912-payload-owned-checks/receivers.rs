#![allow(non_snake_case, dead_code)]
use ethers_core::types::Bytes;
use std::cell::Cell;
use text::Text;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Address = [u8; 20];
type Word = [u64; 4];
type Reply = Result<Option<Address>, Error>;

#[repr(C)]
pub struct Context {
    expiry: u64,
    reserved: u64,
    nonce: u64,
    vault: u8,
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
pub struct Signature {
    answer: Result<Address, usize>,
    sample: usize,
    calls: Cell<u8>,
}

const USER: Address = [21; 20];
const OUTER: Address = [41; 20];
const ID: Word = [1, 2, u64::MAX, 1 << 63];
const NONCE: u64 = 0x0123456789abcdef;

fn string(sample: usize, bit: usize, name: &str) -> String {
    let mut s = String::with_capacity(80);
    if sample & (1 << bit) != 0 {
        s.push_str(name);
        s.push_str("-π");
    }
    s
}
fn report(index: u8, sample: usize, flags: u8, mode: u8, calls: u8, reply: Reply) {
    let (tag, data) = match reply {
        Ok(Some(a)) => (418, a.iter().map(|b| format!("{b:02x}")).collect()),
        Err(Error::Recover(x)) => (126, format!("{x:x}")),
        Err(Error::Vault) => (21, String::new()),
        Err(Error::Chain) => (147, String::new()),
        Err(Error::Expiry) => (144, String::new()),
        Err(Error::Nonce) => (96, String::new()),
        _ => panic!("unexpected result"),
    };
    println!("{index} {sample} {flags} {mode} {calls} {tag} {data}");
}

macro_rules! receiver {
    ($module:ident, $check:ident, $i:literal, $count:literal, $sample:ident,
     [$($field:ident : $ty:ty = $value:expr),+]) => {
        pub mod $module {
            use super::*;
            pub struct Action {
                chain_id: Word,
                chain: ChainSelector,
                $($field: $ty,)+
                nonce: u64,
            }
            pub struct Payload {
                payloadMultiSigUser: Address,
                outerSigner: Address,
                chain_id: Word,
                chain: ChainSelector,
                $($field: $ty,)+
                nonce: u64,
            }

            #[inline(never)]
            fn recover(sig:&Signature, full:&Payload) -> Result<Address,usize> {
                let $sample = sig.sample;
                assert_eq!(full.payloadMultiSigUser,USER);
                assert_eq!(full.outerSigner,OUTER);
                assert_eq!(full.chain_id,ID);
                assert_eq!(full.chain,ChainSelector::Mainnet);
                assert_eq!(full.nonce,NONCE);
                $(assert_eq!(full.$field,$value);)+
                assert_eq!(sig.calls.replace($i),0);
                sig.answer
            }
            #[inline(always)]
            fn checked(full:&Payload, chain:ChainSelector, ctx:&Context, sig:&Signature) -> Reply {
                if chain != full.chain { return Err(Error::Chain); }
                if ctx.vault & 1 != 0 { return Err(Error::Vault); }
                if ctx.nonce != full.nonce { return Err(Error::Nonce); }
                if ctx.expiry != 0 { return Err(Error::Expiry); }
                recover(sig,full).map_err(Error::Recover).map(Some)
            }
            #[inline(never)]
            #[no_mangle]
            pub fn $check(
                a:&Action, chain:ChainSelector, user:&Address, outer:&Address,
                ctx:&Context, sig:&Signature
            ) -> Reply {
                let full=Payload {
                    chain_id:a.chain_id,
                    chain:a.chain,
                    payloadMultiSigUser:*user,
                    outerSigner:*outer,
                    $($field:a.$field.clone(),)+
                    nonce:a.nonce,
                };
                checked(&full,chain,ctx,sig)
            }
            pub fn cases() {
                for $sample in 0..$count {
                    let action = Action {
                        chain_id:ID,
                        chain:ChainSelector::Mainnet,
                        $($field:$value,)+
                        nonce:NONCE,
                    };
                    for flags in 0u8..16 {
                        for mode in 0..3 {
                            let sig=Signature {
                                answer: match mode {
                                    0=>Ok([$i;20]),
                                    1=>Err(0x24680),
                                    _=>Ok([0;20]),
                                },
                                sample:$sample,
                                calls:Cell::new(0),
                            };
                            let ctx=Context {
                                expiry: if flags & 8 !=0 {1<<63} else {0},
                                reserved: u64::MAX,
                                nonce:NONCE ^ if flags & 4 !=0 {1<<63} else {0},
                                vault: 0xfe | ((flags >> 1) & 1),
                            };
                            let chain = if flags & 1 == 0 {
                                ChainSelector::Mainnet
                            } else { ChainSelector::Testnet };
                            let result=$check(&action,chain,&USER,&OUTER,&ctx,&sig);
                            report($i,$sample,flags,mode,sig.calls.get(),result);
                            $(assert_eq!(action.$field,$value);)+
                        }
                    }
                }
            }
        }
    }
}
