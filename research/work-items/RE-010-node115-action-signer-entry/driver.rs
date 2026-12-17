#![forbid(unsafe_code)]
// RE-010 / RE-005. Independently authored function comparison harness.
// Only the three exercised Action variants are implemented in this adapter.
use ethers_core::{
    types::{H160, U256},
    utils::keccak256,
};
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Action {
    tag: u64,
    value: u64,
    asset: u32,
    buy: u8,
    rest: [u8; 219],
}
impl Serialize for Action {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        let (kind, n) = match self.tag {
            0x86 => ("noop", 1),
            0xa9 => ("twapCancel", 3),
            0xab => ("updateIsolatedMargin", 4),
            _ => return Err(serde::ser::Error::custom("unsupported fixture action")),
        };
        let mut map = se.serialize_struct("Action", n)?;
        map.serialize_field("type", kind)?;
        if self.tag == 0xa9 {
            map.serialize_field("a", &self.asset)?;
            map.serialize_field("t", &self.value)?;
        } else if self.tag == 0xab {
            map.serialize_field("asset", &self.asset)?;
            map.serialize_field("isBuy", &(self.buy == 1))?;
            map.serialize_field("ntli", &(self.value as i64))?;
        }
        map.end()
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Context {
    expiry: Option<u64>,
    nonce: u64,
    vault: Option<H160>,
}

use typed::{Agent, Send, Word};
#[repr(C)]
#[derive(Clone, Copy, Serialize)]
struct Signature {
    r: U256,
    s: U256,
    v: u8,
}

#[repr(C)]
struct Payload<'a> {
    action: &'a Action,
    user: H160,
    signer: H160,
}
impl Serialize for Payload<'_> {
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        let mut map = se.serialize_struct("Payload", 3)?;
        map.serialize_field("multiSigUser", &self.user)?;
        map.serialize_field("outerSigner", &self.signer)?;
        map.serialize_field("action", self.action)?;
        map.end()
    }
}
#[repr(C)]
struct Multi<'a> {
    signatures: Vec<Signature>,
    payload: Payload<'a>,
    chain_id: U256,
}

impl Serialize for Multi<'_> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        let mut map = se.serialize_struct("MultiSig", 3)?;
        map.serialize_field("signatureChainId", &self.chain_id)?;
        map.serialize_field("signatures", &self.signatures)?;
        map.serialize_field("payload", &self.payload)?;
        map.end()
    }
}

#[inline(always)]
fn hash<T: Serialize>(action: &T, ctx: &Context) -> [u8; 32] {
    let mut v = rmp_serde::to_vec_named(action).unwrap();
    v.extend(ctx.nonce.to_be_bytes());
    if let Some(a) = &ctx.vault {
        v.push(1);
        v.extend(a.0.iter().copied());
    } else {
        v.push(0)
    }
    if let Some(exp) = &ctx.expiry {
        v.push(0);
        v.extend(exp.to_be_bytes());
    }
    keccak256(v)
}

#[inline(always)]
fn new_agent(chain: u8, connection_id: [u8; 32]) -> Agent {
    Agent {
        source: if chain == 3 { "a" } else { "b" }.to_owned(),
        connection_id,
        chain_id: U256::from(1337u64),
    }
}

#[inline(never)]
fn agent(action: &Action, chain: u8, ctx: Context) -> Agent {
    new_agent(chain, hash(action, &ctx))
}

#[inline(never)]
fn multi(action: &Multi, chain: typed::Chain, ctx: Context) -> Send {
    let hash = Word(hash(action, &ctx));

    Send {
        chain_id: action.chain_id,
        hash,
        chain,
        nonce: ctx.nonce,
    }
}

fn hex(a: &[u8]) -> String {
    a.iter().map(|b| format!("{b:02x}")).collect()
}

use ethers_core::types::transaction::eip712::Eip712Error;
use recovered::{curve, Signature as PublicSig};
type Address = H160;

// Native result projection. The last case fixes the error union extent.
// Only the three failure cases touched by the signer are constructed.
#[allow(dead_code)]
#[derive(Debug)]
#[repr(u16)]
enum Error {
    Empty = 0,
    Nonce = 96,
    Recover(anyhow::Error) = 126,
    Chain = 147,
    Other([u64; 13]) = 417,
}

use ethers_core::types::transaction::eip712::Eip712;
type Inner<'a> = (H160, H160, &'a Action);

trait Typed: Eip712 {
    fn generate(&self) -> Result<ethers_core::types::H256, Eip712Error> {
        let hash = self
            .encode_eip712()
            .map_err(|e| Eip712Error::Message(e.to_string()))?;
        Ok(hash.into())
    }
}
impl Typed for Agent {}
impl Typed for Send {}

mod recover_address {
    use super::*;
    pub(super) fn typed(a: &Agent, sig: &PublicSig) -> anyhow::Result<Address> {
        let digest = a.generate()?;
        curve(sig, digest.0)
    }
    pub(super) fn send(a: &Send, sig: &PublicSig) -> anyhow::Result<Address> {
        let digest = a.generate()?;
        curve(sig, digest.0)
    }
}
#[inline(never)]
fn direct(action: &Action, chain: u8, ctx: Context, sig: &PublicSig) -> Result<Address, Error> {
    let a = agent(action, chain, ctx);
    recover_address::typed(&a, sig).map_err(Error::Recover)
}
#[inline(never)]
fn outer(
    action: &Multi,
    chain: typed::Chain,
    ctx: Context,
    sig: &PublicSig,
) -> Result<Option<Address>, Error> {
    let a = multi(action, chain, ctx);
    if chain != a.chain {
        return Err(Error::Chain);
    }
    if ctx.nonce != a.nonce {
        return Err(Error::Nonce);
    }
    { recover_address::send(&a, sig).map_err(Error::Recover) }.map(Some)
}
#[inline(never)]
fn recover(action: &Inner, chain: u8, ctx: Context, sig: &PublicSig) -> Result<Address, Error> {
    let a = new_agent(chain, hash(action, &ctx));
    recover_address::typed(&a, sig).map_err(Error::Recover)
}
fn show(result: Result<Address, Error>) -> String {
    match result {
        Ok(a) => format!("{a:x}"),
        Err(Error::Recover(e)) => match e.downcast_ref::<secp256k1::Error>() {
            Some(secp256k1::Error::InvalidRecoveryId) => "126/6".to_owned(),
            Some(secp256k1::Error::InvalidSignature) => "126/3".to_owned(),
            _ => panic!("unexpected recovery failure {e:?}"),
        },
        Err(e) => panic!("unexpected failure {e:?}"),
    }
}
fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Action>(), 240);
    assert_eq!(size_of::<Context>(), 48);
    assert_eq!(size_of::<Result<Address, Error>>(), 112);
    assert_eq!(size_of::<Result<Option<Address>, Error>>(), 112);
    assert_eq!(offset_of!(Context, nonce), 16);
    assert_eq!(offset_of!(Inner, 0), 0);
    assert_eq!(offset_of!(Inner, 1), 20);
    assert_eq!(offset_of!(Inner, 2), 40);
    assert_eq!(size_of::<PublicSig>(), 72);
    assert_eq!(size_of::<Signature>(), 72);
    assert_eq!(offset_of!(Multi, chain_id), 72);
    assert_eq!(offset_of!(Send, hash), 32);
    assert_eq!(offset_of!(Send, nonce), 64);
    assert_eq!(offset_of!(Send, chain), 72);
    assert_eq!(offset_of!(Agent, connection_id), 24);
    assert_eq!(offset_of!(Agent, chain_id), 56);
    assert_eq!(offset_of!(Context, vault), 24);
    typed::check_names();
    let pool: [Signature; 16] = std::array::from_fn(|i| Signature {
        r: U256::from(i),
        s: U256([u64::MAX - i as u64, 0, 0, i as u64]),
        v: (i + 27) as u8,
    });
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (native, values) = line.split_once(' ').unwrap();
        let args = values
            .split_whitespace()
            .map(|x| x.parse::<u64>().unwrap())
            .collect::<Vec<_>>();
        let [index, value, asset, buy, chain, has_expiry, expiry, nonce, has_vault, count, top] =
            args[..]
        else {
            panic!("bad fixture")
        };
        let action = Action {
            tag: 0x86 + index,
            value,
            asset: asset as u32,
            buy: buy as u8,
            rest: [0; 219],
        };
        let ctx = black_box(Context {
            expiry: (has_expiry == 1).then_some(expiry),
            nonce,
            vault: (has_vault == 1).then_some(H160([0x83; 20])),
        });
        assert!(has_vault <= 1 && has_expiry <= 1 && buy <= 1 && chain < 4);
        let mut signatures = Vec::new();
        signatures.extend_from_slice(&pool[..count as usize]);
        let payload = Payload {
            action: &action,
            user: H160(std::array::from_fn(|i| 21 + i as u8)),
            signer: H160(std::array::from_fn(|i| 41 + i as u8)),
        };
        let envelope = Multi {
            signatures,
            payload,
            chain_id: U256([value, 0, 0, top]),
        };

        assert_eq!(native.len(), 130);
        let raw: [u8; 65] =
            std::array::from_fn(|i| u8::from_str_radix(&native[i * 2..i * 2 + 2], 16).unwrap());
        let sig = black_box(PublicSig {
            r: U256::from_little_endian(&raw[..32]),
            s: U256::from_little_endian(&raw[32..64]),
            v: raw[64],
        });
        let selector = [
            typed::Chain::Local,
            typed::Chain::Sandbox,
            typed::Chain::Testnet,
            typed::Chain::Mainnet,
        ][chain as usize];
        let payload = (envelope.payload.user, envelope.payload.signer, &action);
        // Keep a callable error destructor and encoding entry for the ABI probe.
        let _ = black_box(std::ptr::drop_in_place::<Eip712Error>);
        let plain = black_box(direct(&action, chain as u8, ctx, &sig));
        let result = black_box(
            outer
                as fn(&Multi, typed::Chain, Context, &PublicSig) -> Result<Option<Address>, Error>,
        )(&envelope, selector, ctx, &sig);
        let collected = black_box(
            recover as fn(&Inner, u8, Context, &PublicSig) -> Result<Address, Error>,
        )(&payload, chain as u8, ctx, &sig);
        let a = agent(black_box(&action), chain as u8, ctx);
        let s = multi(black_box(&envelope), selector, ctx);
        let encoded =
            black_box(Send::encode_eip712 as fn(&Send) -> Result<[u8; 32], Eip712Error>)(&s)
                .unwrap();
        assert_eq!(encoded, s.generate().unwrap().0);
        let inner = new_agent(chain as u8, hash(&payload, &ctx));
        println!(
            "{} {} {} {} {} {}",
            hex(&a.generate().unwrap().0),
            hex(&inner.generate().unwrap().0),
            hex(&s.generate().unwrap().0),
            show(plain),
            show(collected),
            show(result.map(Option::unwrap))
        );
    }
}
