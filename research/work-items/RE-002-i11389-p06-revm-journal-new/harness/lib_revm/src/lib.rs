#![forbid(unsafe_code)]
#![allow(dead_code)]

use alloy_consensus::{Header, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope, TxLegacy};
use alloy_primitives::{Address, Bytes, U256};
use alloy_rlp::{Decodable, Encodable};
use alloy_trie::{HashBuilder, Nibbles, TrieAccount};
use revm::context::{BlockEnv, CfgEnv, Context, TxEnv};
use revm::context_interface::result::ExecutionResult;
use revm::database::{CacheDB, EmptyDB};
use revm::database_interface::EmptyDBTyped;
use revm::handler::{ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainContext};
use revm::inspector::NoOpInspector;
use revm::precompile::{PrecompileSpecId, Precompiles};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{keccak256, TxKind};
use revm::state::{AccountInfo, Bytecode};


// RE-002 #11389 (MIT): a local context with a lazily created memory buffer and a boxed
// error string (24 bytes, from RE-002-node115-revm-chainid-layout/probe.rs). It is a
// comparison context, not a claim about the private Rust types of node #115.
pub mod lazy {
    use revm::context::LocalContextTr;
    use std::{cell::{OnceCell, RefCell}, rc::Rc};
    #[derive(Default)]
    pub struct LazyLocal {
        memory: OnceCell<Rc<RefCell<Vec<u8>>>>,
        error: Option<Box<str>>,
    }
    impl LocalContextTr for LazyLocal {
        fn shared_memory_buffer(&self) -> &Rc<RefCell<Vec<u8>>> {
            self.memory.get_or_init(Default::default)
        }
        fn clear(&mut self) {
            if let Some(buffer) = self.memory.get() {
                buffer.borrow_mut().clear();
            }
            self.error = None;
        }
        fn set_precompile_error_context(&mut self, error: String) {
            self.error = Some(error.into_boxed_str());
        }
        fn take_precompile_error_context(&mut self) -> Option<String> {
            self.error.take().map(String::from)
        }
    }
}

#[inline(never)]
fn ex_precompiles(buf: &[u8]) {
    let gas_limit = core::hint::black_box(1_000_000u64);
    for spec in [
        PrecompileSpecId::HOMESTEAD,
        PrecompileSpecId::BYZANTIUM,
        PrecompileSpecId::ISTANBUL,
        PrecompileSpecId::BERLIN,
        PrecompileSpecId::CANCUN,
        PrecompileSpecId::PRAGUE,
        PrecompileSpecId::OSAKA,
    ] {
        let precompiles = Precompiles::new(spec);
        for addr in precompiles.addresses() {
            if let Some(p) = precompiles.get(addr) {
                let _ = core::hint::black_box(p.execute(buf, gas_limit, 0));
            }
        }
    }
    // Also exercise individual precompile modules directly
    let _ = core::hint::black_box(revm::precompile::secp256k1::ec_recover_run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::hash::sha256_run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::hash::ripemd160_run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::identity::identity_run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::modexp::byzantium_run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::modexp::berlin_run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::modexp::osaka_run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::bn254::run_add(buf, 150, gas_limit));
    let _ = core::hint::black_box(revm::precompile::bn254::run_mul(buf, 6000, gas_limit));
    let _ = core::hint::black_box(revm::precompile::bn254::run_pair(buf, 34000, 45000, gas_limit));
    let _ = core::hint::black_box(revm::precompile::blake2::run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::kzg_point_evaluation::run(buf, gas_limit));
    let _ = core::hint::black_box(revm::precompile::secp256r1::p256_verify(buf, gas_limit));
}

fn lazy_evm<CTX: revm::context::ContextTr>(ctx: CTX) -> revm::handler::MainnetEvm<CTX> {
    use revm::context::Cfg;
    let spec = ctx.cfg().spec().into();
    revm::context::Evm {
        ctx,
        inspector: (),
        instruction: revm::handler::instructions::EthInstructions::new_mainnet_with_spec(spec),
        precompiles: revm::handler::EthPrecompiles::new(spec),
        frame_stack: revm::context::FrameStack::new_prealloc(8),
    }
}

#[inline(never)]
fn ex_revm_exec(buf: &[u8]) {
    let mut db = CacheDB::new(EmptyDB::default());
    let target = Address::from([0x11; 20]);
    let caller = Address::from([0x22; 20]);
    let code = Bytecode::new_raw(Bytes::copy_from_slice(buf));
    db.insert_account_info(
        target,
        AccountInfo {
            balance: U256::from(1_000_000_000u64),
            nonce: 1,
            code_hash: code.hash_slow(),
            code: Some(code),
            account_id: None,
        },
    );
    db.insert_account_info(
        caller,
        AccountInfo {
            balance: U256::from(10_000_000_000_000u64),
            nonce: 0,
            code_hash: revm::primitives::KECCAK_EMPTY,
            code: None,
            account_id: None,
        },
    );

    for spec in [SpecId::CANCUN, SpecId::PRAGUE, SpecId::OSAKA] {
        let mut cfg = CfgEnv::default();
        cfg.spec = spec;
        let block = BlockEnv::default();
        let tx = TxEnv::builder()
            .caller(caller)
            .kind(TxKind::Call(target))
            .data(Bytes::copy_from_slice(buf))
            .gas_limit(1_000_000)
            .gas_price(1)
            .build()
            .unwrap();
        let mut evm = Context::mainnet()
            .with_db(db.clone())
            .modify_cfg_chained(|c| *c = cfg.clone())
            .modify_block_chained(|b| *b = block.clone())
            .build_mainnet();
        if let Ok(res) = evm.transact_commit(tx.clone()) {
            let _ = core::hint::black_box(matches!(res, ExecutionResult::Success { .. }));
        }
        let ctx_l = Context::mainnet()
            .with_db(db.clone())
            .with_local(lazy::LazyLocal::default())
            .modify_cfg_chained(|c| *c = cfg.clone());
        let mut evm_l = lazy_evm(ctx_l);
        let _ = core::hint::black_box(evm_l.transact(tx.clone()));
        let ctx_e = Context::mainnet()
            .with_db(EmptyDB::default())
            .with_local(lazy::LazyLocal::default())
            .modify_cfg_chained(|c| *c = cfg.clone());
        let mut evm_e = lazy_evm(ctx_e);
        let _ = core::hint::black_box(evm_e.transact(tx.clone()));
        let mut evm_i = Context::mainnet()
            .with_db(EmptyDBTyped::<std::convert::Infallible>::default())
            .modify_cfg_chained(|c| *c = cfg)
            .build_mainnet_with_inspector(NoOpInspector);
        let _ = core::hint::black_box(evm_i.transact(tx));
    }
}

#[inline(never)]
fn ex_alloy_trie_rlp_consensus(buf: &[u8]) {
    // keccak-asm + alloy-primitives
    let mut k = keccak_asm::Keccak256::new();
    use keccak_asm::Digest;
    k.update(buf);
    let _ = core::hint::black_box(k.finalize());
    let h = core::hint::black_box(keccak256(buf));

    // nybbles + alloy-trie HashBuilder
    let nib1 = Nibbles::unpack(h);
    let nib2 = Nibbles::unpack(keccak256(h));
    let _ = core::hint::black_box(nib1.common_prefix_length(&nib2));
    let mut hb = HashBuilder::default().with_updates(true);
    if nib1 < nib2 {
        hb.add_leaf(nib1, buf);
        hb.add_leaf(nib2, buf);
    } else {
        hb.add_leaf(nib2, buf);
        hb.add_leaf(nib1, buf);
    }
    let _ = core::hint::black_box(hb.root());
    let _ = core::hint::black_box(hb.split());

    // TrieAccount RLP
    let acc = TrieAccount::default();
    let mut out = Vec::new();
    acc.encode(&mut out);
    let _ = core::hint::black_box(TrieAccount::decode(&mut out.as_slice()));

    // alloy-consensus Header / Tx envelopes RLP + serde
    let mut sl = buf;
    let _ = core::hint::black_box(Header::decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(TxEnvelope::decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(TxLegacy::decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(TxEip2930::decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(TxEip1559::decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(TxEip4844::decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(TxEip7702::decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(Signed::<TxLegacy>::rlp_decode(&mut sl));
    let mut sl = buf;
    let _ = core::hint::black_box(Signed::<TxEip1559>::rlp_decode(&mut sl));

    let hdr = Header::default();
    out.clear();
    hdr.encode(&mut out);
    let _ = core::hint::black_box(serde_json::to_vec(&hdr));
    let _ = core::hint::black_box(serde_json::from_slice::<Header>(buf));
    let _ = core::hint::black_box(serde_json::from_slice::<TxEnvelope>(buf));
    let _ = core::hint::black_box(out);
}

#[inline(never)]
pub fn exercise_all(buf: &[u8]) {
    ex_precompiles(buf);
    ex_revm_exec(buf);
    ex_alloy_trie_rlp_consensus(buf);
}
