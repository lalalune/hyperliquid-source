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
    has_expiry: u32,
    expiry: u64,
    nonce: u64,
    has_vault: u8,
    vault: [u8; 20],
}

#[repr(C)]
struct Agent {
    source: String,
    connection_id: [u8; 32],
    chain_id: U256,
}

#[repr(C, align(8))]
struct Word([u8; 32]);
struct Send {
    chain_id: U256,
    chain: u8,
    hash: Word,
    nonce: u64,
}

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
    if ctx.has_vault == 1 {
        let a = &ctx.vault;
        v.push(1);
        v.extend(a.iter().copied());
    } else {
        v.push(0)
    }
    if ctx.has_expiry == 1 {
        let exp = &ctx.expiry;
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
fn multi(action: &Multi, chain: u8, ctx: Context) -> Send {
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
fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Action>(), 240);
    assert_eq!(size_of::<Signature>(), 72);
    assert_eq!(offset_of!(Multi, chain_id), 72);
    assert_eq!(offset_of!(Send, hash), 32);
    assert_eq!(offset_of!(Send, nonce), 64);
    assert_eq!(offset_of!(Send, chain), 72);
    assert_eq!(offset_of!(Agent, connection_id), 24);
    assert_eq!(offset_of!(Agent, chain_id), 56);
    assert_eq!(offset_of!(Context, vault), 25);
    let pool: [Signature; 16] = std::array::from_fn(|i| Signature {
        r: U256::from(i),
        s: U256([u64::MAX - i as u64, 0, 0, i as u64]),
        v: (i + 27) as u8,
    });
    for line in std::io::stdin().lines() {
        let args = line
            .unwrap()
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
            has_expiry: has_expiry as u32,
            expiry,
            nonce,
            has_vault: has_vault as u8,
            vault: [0x83; 20],
        });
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
        let a = agent(black_box(&action), chain as u8, ctx);
        let s = multi(black_box(&envelope), chain as u8, ctx);
        assert_eq!(a.chain_id, U256::from(1337));
        assert_eq!(s.chain_id, envelope.chain_id);
        assert_eq!(s.chain as u64, chain);
        assert_eq!(s.nonce, nonce);
        println!(
            "{} {} {} {} {}",
            a.source,
            hex(&a.connection_id),
            hex(&s.hash.0),
            hex(&rmp_serde::to_vec_named(&action).unwrap()),
            hex(&rmp_serde::to_vec_named(&envelope).unwrap())
        );
    }
}
