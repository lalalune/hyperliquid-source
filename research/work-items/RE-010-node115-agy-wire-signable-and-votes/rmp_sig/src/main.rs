
use rmp_sig_probe::{keccak256, U256};
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
#[derive(Clone, Copy)]
struct H160([u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        se.serialize_bytes(&self.0)
    }
}

#[repr(C)]
struct Action { tag: u64, value: u64, asset: u32, buy: u8, rest: [u8; 219] }
impl Serialize for Action {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        let mut map = se.serialize_struct("Action", 4)?;
        map.serialize_field("type", &self.tag)?;
        map.serialize_field("a", &self.asset)?;
        map.serialize_field("t", &self.value)?;
        map.serialize_field("b", &(self.buy == 1))?;
        map.end()
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Context { has_expiry: u32, expiry: u64, nonce: u64, has_vault: u8, vault: [u8; 20] }

#[repr(C)]
struct Agent { source: String, connection_id: [u8; 32], chain_id: U256 }

#[repr(C, align(8))]
struct Word([u8; 32]);
struct SendMultiSig { chain_id: U256, chain: u8, hash: Word, nonce: u64 }

#[repr(C)]
struct Payload<'a> { action: &'a Action, user: H160, signer: H160 }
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
#[derive(Clone, Copy)]
struct Signature { r: U256, s: U256, v: u8 }
impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        let mut map = se.serialize_struct("Signature", 3)?;
        map.serialize_field("r", &self.r)?;
        map.serialize_field("s", &self.s)?;
        map.serialize_field("v", &self.v)?;
        map.end()
    }
}

#[repr(C)]
struct Multi<'a> { signatures: Vec<Signature>, payload: Payload<'a>, chain_id: U256 }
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
        v.push(0);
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
fn make_agent(action: &Action, chain: u8, ctx: Context) -> Agent {
    new_agent(chain, hash(action, &ctx))
}

#[inline(never)]
fn make_multi(action: &Multi, chain: u8, ctx: Context) -> SendMultiSig {
    let hash = Word(hash(action, &ctx));
    SendMultiSig { chain_id: action.chain_id, hash, chain, nonce: ctx.nonce }
}

fn main() {
    let mut dummy: Vec<u64> = Vec::new();
    dummy.reserve(black_box(4));
    black_box(dummy);
    let action = black_box(Action { tag: 0x86, value: 0, asset: 0, buy: 0, rest: [0; 219] });
    let ctx = black_box(Context { has_expiry: 0, expiry: 0, nonce: 1, has_vault: 0, vault: [0; 20] });
    black_box(make_agent(&action, black_box(3), ctx));
    let multi = black_box(Multi {
        signatures: Vec::new(),
        payload: Payload { action: &action, user: H160([0; 20]), signer: H160([0; 20]) },
        chain_id: U256::from(1u64),
    });
    black_box(make_multi(&multi, black_box(3), ctx));
}
