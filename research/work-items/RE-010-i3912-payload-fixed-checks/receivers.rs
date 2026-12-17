#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]
use std::cell::Cell;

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
    reply: Result<Address, usize>,
    calls: Cell<usize>,
}

const USER: Address = [21; 20];
const OUTER: Address = [41; 20];
const ID: Word = [1, 2, u64::MAX, 1 << 63];
const NONCE: u64 = 0x0123456789abcdef;

fn show(index: u8, flags: u8, mode: u8, calls: usize, reply: Reply) {
    let (tag, data) = match reply {
        Ok(Some(a)) => (418, a.iter().map(|b| format!("{b:02x}")).collect()),
        Err(Error::Recover(x)) => (126, format!("{x:x}")),
        Err(Error::Vault) => (21, String::new()),
        Err(Error::Chain) => (147, String::new()),
        Err(Error::Expiry) => (144, String::new()),
        Err(Error::Nonce) => (96, String::new()),
        _ => panic!("unexpected result"),
    };
    println!("{index} {flags} {mode} {calls} {tag} {data}");
}

macro_rules! receiver {
    ($name:ident, $i:literal, [$($field:ident : $ty:ty = $sample:expr),+]) => {
        pub mod $name {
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
            fn recover(signature:&Signature, full:&Payload) -> Result<Address,usize> {
                assert_eq!(full.payloadMultiSigUser,USER);
                assert_eq!(full.outerSigner,OUTER);
                assert_eq!(full.chain_id,ID);
                assert_eq!(full.chain,ChainSelector::Mainnet);
                assert_eq!(full.nonce,NONCE);
                $(assert_eq!(full.$field,$sample);)+
                assert_eq!(signature.calls.replace($i),0);
                signature.reply
            }
            #[inline(never)]
            pub fn $name(
                a:&Action, chain:ChainSelector, user:&Address, outer:&Address,
                ctx:&Context, sig:&Signature
            ) -> Reply {
                let full=Payload {
                    chain_id:a.chain_id,
                    chain:a.chain,
                    payloadMultiSigUser:*user,
                    outerSigner:*outer,
                    $($field:a.$field,)+
                    nonce:a.nonce,
                };
                if chain != full.chain { return Err(Error::Chain); }
                if ctx.vault & 1 != 0 { return Err(Error::Vault); }
                if ctx.nonce != full.nonce { return Err(Error::Nonce); }
                if ctx.expiry != 0 { return Err(Error::Expiry); }
                recover(sig,&full).map_err(Error::Recover).map(Some)
            }
            pub fn cases(){
                let action = Action {
                    chain_id:ID,
                    chain:ChainSelector::Mainnet,
                    $($field:$sample,)+
                    nonce:NONCE,
                };
                for flags in 0u8..16 {
                    for mode in 0..3 {
                        let sig=Signature {
                            reply: match mode {
                                0=>Ok([$i;20]),
                                1=>Err(0x24680),
                                _=>Ok([0;20]),
                            },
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
                        let result=$name(&action,chain,&USER,&OUTER,&ctx,&sig);
                        show($i,flags,mode,sig.calls.get(),result);
                    }
                }
            }
        }
    }
}
