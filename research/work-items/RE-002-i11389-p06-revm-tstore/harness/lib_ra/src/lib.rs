#![forbid(unsafe_code)]
use alloy_consensus::{
    Header, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope, TxLegacy,
};
use alloy_primitives::{Address, Bytes, FixedBytes, B256, U256};
use alloy_rlp::{Decodable, Encodable};
use alloy_trie::proof::ProofRetainer;
use alloy_trie::{HashBuilder, Nibbles, TrieAccount};
use revm::context::{BlockEnv, CfgEnv, Context, TxEnv};
use revm::database::{CacheDB, EmptyDB};
use revm::database_interface::{Database, DatabaseRef, ErasedError};
use revm::handler::{ExecuteEvm, MainBuilder, MainContext};
use revm::inspector::{InspectCommitEvm, InspectEvm, Inspector, NoOpInspector};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{keccak256, TxKind};
use revm::state::{AccountInfo, Bytecode};
use std::convert::Infallible;

#[derive(Default)]
struct DummyDb;
impl Database for DummyDb {
    type Error = Infallible;
    #[inline(never)]
    fn basic(&mut self, addr: Address) -> Result<Option<AccountInfo>, Self::Error> {
        std::hint::black_box(addr);
        Ok(None)
    }
    #[inline(never)]
    fn code_by_hash(&mut self, hash: B256) -> Result<Bytecode, Self::Error> {
        std::hint::black_box(hash);
        Ok(Bytecode::default())
    }
    #[inline(never)]
    fn storage(&mut self, addr: Address, idx: U256) -> Result<U256, Self::Error> {
        std::hint::black_box((addr, idx));
        Ok(U256::ZERO)
    }
    #[inline(never)]
    fn block_hash(&mut self, num: u64) -> Result<B256, Self::Error> {
        std::hint::black_box(num);
        Ok(B256::ZERO)
    }
}
impl DatabaseRef for DummyDb {
    type Error = Infallible;
    #[inline(never)]
    fn basic_ref(&self, addr: Address) -> Result<Option<AccountInfo>, Self::Error> {
        std::hint::black_box(addr);
        Ok(None)
    }
    #[inline(never)]
    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, Self::Error> {
        std::hint::black_box(hash);
        Ok(Bytecode::default())
    }
    #[inline(never)]
    fn storage_ref(&self, addr: Address, idx: U256) -> Result<U256, Self::Error> {
        std::hint::black_box((addr, idx));
        Ok(U256::ZERO)
    }
    #[inline(never)]
    fn block_hash_ref(&self, num: u64) -> Result<B256, Self::Error> {
        std::hint::black_box(num);
        Ok(B256::ZERO)
    }
}

#[derive(Default)]
struct DummyDbErased;
impl Database for DummyDbErased {
    type Error = ErasedError;
    #[inline(never)]
    fn basic(&mut self, addr: Address) -> Result<Option<AccountInfo>, Self::Error> {
        std::hint::black_box(addr);
        Ok(None)
    }
    #[inline(never)]
    fn code_by_hash(&mut self, hash: B256) -> Result<Bytecode, Self::Error> {
        std::hint::black_box(hash);
        Ok(Bytecode::default())
    }
    #[inline(never)]
    fn storage(&mut self, addr: Address, idx: U256) -> Result<U256, Self::Error> {
        std::hint::black_box((addr, idx));
        Ok(U256::ZERO)
    }
    #[inline(never)]
    fn block_hash(&mut self, num: u64) -> Result<B256, Self::Error> {
        std::hint::black_box(num);
        Ok(B256::ZERO)
    }
}
impl DatabaseRef for DummyDbErased {
    type Error = ErasedError;
    #[inline(never)]
    fn basic_ref(&self, addr: Address) -> Result<Option<AccountInfo>, Self::Error> {
        std::hint::black_box(addr);
        Ok(None)
    }
    #[inline(never)]
    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, Self::Error> {
        std::hint::black_box(hash);
        Ok(Bytecode::default())
    }
    #[inline(never)]
    fn storage_ref(&self, addr: Address, idx: U256) -> Result<U256, Self::Error> {
        std::hint::black_box((addr, idx));
        Ok(U256::ZERO)
    }
    #[inline(never)]
    fn block_hash_ref(&self, num: u64) -> Result<B256, Self::Error> {
        std::hint::black_box(num);
        Ok(B256::ZERO)
    }
}

struct DummyInspector(u64);
impl<CTX> Inspector<CTX> for DummyInspector {
    #[inline(never)]
    fn step(&mut self, _interp: &mut revm::interpreter::Interpreter, _ctx: &mut CTX) {
        self.0 = self.0.wrapping_add(1);
    }
}

#[inline(never)]
fn ex_trie(buf: &[u8]) {
    let h1 = keccak256(buf);
    let h2 = keccak256(h1);
    let n1 = Nibbles::unpack(h1);
    let n2 = Nibbles::unpack(h2);
    let retainer = ProofRetainer::from_iter([n1.clone(), n2.clone()]);
    let mut hb = HashBuilder::default().with_proof_retainer(retainer);
    let mut enc = Vec::new();
    let acc = TrieAccount {
        nonce: 1,
        balance: U256::from(42u64),
        storage_root: h1,
        code_hash: h2,
    };
    acc.encode(&mut enc);
    if n1 < n2 {
        hb.add_leaf(n1, &enc);
        hb.add_leaf(n2, &enc);
    } else {
        hb.add_leaf(n2, &enc);
        hb.add_leaf(n1, &enc);
    }
    let root = hb.root();
    let proofs = hb.take_proof_nodes();
    std::hint::black_box((root, proofs));
}

#[inline(never)]
fn ex_ruint_and_consensus(buf: &[u8]) {
    let u = U256::from_be_slice(&buf[..buf.len().min(32)]);
    let v = U256::from(1_000_000_007u64);
    let _ = std::hint::black_box(u.checked_div(v));
    let _ = std::hint::black_box(u.checked_rem(v));
    let _ = std::hint::black_box(u.widening_mul::<256, 4, 512, 8>(v));
    let _ = std::hint::black_box(serde_json::to_string(&u));
    let _ = std::hint::black_box(serde_json::from_slice::<U256>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<ruint::Uint<128, 2>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<ruint::Uint<160, 3>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<ruint::Uint<64, 1>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<FixedBytes<32>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<Address>(buf));

    let mut sl = buf;
    let _ = std::hint::black_box(TxLegacy::decode(&mut sl));
    let mut sl = buf;
    let _ = std::hint::black_box(TxEip2930::decode(&mut sl));
    let mut sl = buf;
    let _ = std::hint::black_box(TxEip1559::decode(&mut sl));
    let mut sl = buf;
    let _ = std::hint::black_box(TxEip4844::decode(&mut sl));
    let mut sl = buf;
    let _ = std::hint::black_box(TxEip7702::decode(&mut sl));
    let mut sl = buf;
    let _ = std::hint::black_box(TxEnvelope::decode(&mut sl));
    let mut sl = buf;
    let _ = std::hint::black_box(Header::decode(&mut sl));
    let _ = std::hint::black_box(serde_json::from_slice::<TxEnvelope>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<Signed<TxEip1559>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<Signed<TxEip7702>>(buf));
}

#[inline(never)]
fn ex_revm(buf: &[u8]) {
    let target = Address::from([0x11; 20]);
    let caller = Address::from([0x22; 20]);
    let mut cfg = CfgEnv::default();
    cfg.spec = SpecId::PRAGUE;
    let tx = TxEnv::builder()
        .caller(caller)
        .kind(TxKind::Call(target))
        .data(Bytes::copy_from_slice(buf))
        .gas_limit(1_000_000)
        .gas_price(1)
        .build()
        .unwrap();

    let mut db = DummyDb;
    let mut evm1 = Context::mainnet()
        .with_db(&mut db)
        .modify_cfg_chained(|c| *c = cfg.clone())
        .modify_block_chained(|b| *b = BlockEnv::default())
        .build_mainnet();
    let _ = std::hint::black_box(evm1.transact(tx.clone()));

    let mut evm2 = Context::mainnet()
        .with_db(CacheDB::new(DummyDb))
        .modify_cfg_chained(|c| *c = cfg.clone())
        .build_mainnet_with_inspector(DummyInspector(0));
    let _ = std::hint::black_box(evm2.inspect_tx(tx.clone()));

    let mut evm3 = Context::mainnet()
        .with_db(CacheDB::new(EmptyDB::default()))
        .modify_cfg_chained(|c| *c = cfg.clone())
        .build_mainnet_with_inspector(NoOpInspector);
    let _ = std::hint::black_box(evm3.inspect_tx_commit(tx.clone()));

    let mut evm4 = Context::mainnet()
        .with_db(CacheDB::new(DummyDbErased))
        .modify_cfg_chained(|c| *c = cfg)
        .build_mainnet_with_inspector(DummyInspector(1));
    let _ = std::hint::black_box(evm4.inspect_tx(tx));
}

pub fn exercise_all() {
    let buf = std::hint::black_box(&[0x60u8, 0x01, 0x60, 0x02, 0x01][..]);
    ex_trie(buf);
    ex_ruint_and_consensus(buf);
    ex_revm(buf);
}
