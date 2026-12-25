//! Whole EVM blocks from the transaction pools against node #115: its builder `0x29a6b90` ran over every chain of
//! `research/work-items/RE-011-i3918-whole-blocks/chains.txt`. The block hash covers the header, the transactions and
//! the receipts with their gas and logs. Pools, L1 effects and the state are compared as well.

use std::collections::BTreeMap;
use std::fs;

use evm::block_nonces::EvmPools;
use evm::core_writer_gate::CoreWriterUserState;
use evm::{
    keccak256, AccessListItem, EvmAccountRecord, EvmBlockKind, ExecutorConfig, ExitKind, L1Effect, L1EffectSink,
    Transaction, TxEnvelope, TxKind, U256,
};
use evm_rpc::system_tx::{
    signed_tx_encoding, AccessListItem as WireItem, TransactionWire, TxEip1559Wire, TxEip2930Wire, TxLegacyWire,
    TxSignature,
};
use global_constants::ChainName;
use hl_node::engine::NodeEngine;

const CHAINS: &str = include_str!("../../../research/work-items/RE-011-i3918-whole-blocks/chains.txt");
const SYSTEM: [[u8; 20]; 3] = [[0x22; 20], [0x33; 20], [0x55; 20]];

/// The exchange as the target saw it: HYPE is token 150, no other token has a contract, and it knows one user.
#[derive(Default)]
struct Exchange(Vec<L1Effect>);

impl L1EffectSink for Exchange {
    fn apply(&mut self, effect: &L1Effect) {
        self.0.push(effect.clone());
    }

    fn hype_token(&self) -> Option<u64> {
        Some(150)
    }

    fn core_writer_users(&self) -> Option<&dyn CoreWriterUserState> {
        Some(&OneUser)
    }
}

struct OneUser;

impl CoreWriterUserState for OneUser {
    fn is_multi_sig(&self, _: &[u8; 20]) -> bool {
        false
    }

    fn has_user_state(&self, user: &[u8; 20]) -> bool {
        *user == [0xa1; 20]
    }

    fn is_vault(&self, _: &[u8; 20]) -> bool {
        false
    }
}

fn bytes(s: &str) -> Vec<u8> {
    let s = if s == "-" { "" } else { s };
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn array<const N: usize>(s: &str) -> [u8; N] {
    bytes(s).try_into().unwrap()
}

/// A number in hexadecimal without leading zeros.
fn word(s: &str) -> U256 {
    U256::from_be_bytes(array(&format!("{s:0>64}")))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn transaction(f: &[&str]) -> Transaction {
    let number = |i: usize| f[i].parse::<u128>().unwrap();
    let list: Vec<AccessListItem> = f[11]
        .split(',')
        .filter(|item| *item != "-")
        .map(|item| {
            let mut parts = item.split(':');
            AccessListItem {
                address: array(parts.next().unwrap()),
                slots: parts.map(|slot| word(slot).to_be_bytes()).collect(),
            }
        })
        .collect();
    let (nonce, gas_limit, input) = (number(3) as u64, number(7) as u64, bytes(f[10]));
    let to = (f[5] != "-").then(|| array(f[5]));
    let (value, price) = (U256::from_u128(number(6)), number(8));
    let tip = if f[1] == "2" { number(9) } else { price };
    let chain_id = (f[2] != "-").then(|| number(2) as u64);
    let signature = TxSignature { y_parity: f[12] == "1", r: word(f[13]), s: word(f[14]) };
    let access_list: Vec<_> =
        list.iter().map(|i| WireItem { address: i.address, storage_keys: i.slots.clone() }).collect();
    let data = input.clone();
    let wire = match f[1] {
        "0" => TransactionWire::Legacy(TxLegacyWire { chain_id, nonce, gas_price: price, gas_limit, to, value, input }),
        "1" => TransactionWire::Eip2930(TxEip2930Wire {
            chain_id: chain_id.unwrap(),
            nonce,
            gas_price: price,
            gas_limit,
            to,
            value,
            access_list,
            input,
        }),
        _ => TransactionWire::Eip1559(TxEip1559Wire {
            chain_id: chain_id.unwrap(),
            nonce,
            gas_limit,
            max_fee_per_gas: price,
            max_priority_fee_per_gas: tip,
            to,
            value,
            access_list,
            input,
        }),
    };
    Transaction {
        caller: array(f[4]),
        kind: to.map_or(TxKind::Create, TxKind::Call),
        nonce,
        value,
        data,
        gas_limit,
        max_fee_per_gas: U256::from_u128(price),
        max_priority_fee_per_gas: U256::from_u128(tip),
        access_list: list,
        hash: keccak256(&signed_tx_encoding(&wire, &signature)),
        envelope: Some(TxEnvelope {
            tx_type: f[1].parse().unwrap(),
            chain_id,
            y_parity: signature.y_parity,
            r: signature.r,
            s: signature.s,
        }),
    }
}

type Accounts = BTreeMap<[u8; 20], (u64, u128, [u8; 32])>;

struct Chain {
    name: String,
    engine: NodeEngine,
    pools: EvmPools<Transaction>,
    accounts: Accounts,
    storage: BTreeMap<([u8; 20], [u8; 32]), U256>,
    blocks: u64,
}

impl Chain {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-whole-blocks-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut engine = NodeEngine::open_or_restore(ChainName::Mainnet, &dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
        engine.install_evm_system_contracts();
        Self {
            name: name.to_string(),
            engine,
            pools: EvmPools::default(),
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            blocks: 0,
        }
    }

    /// The lines of what this node makes of the next block, in the form of `chains.txt`.
    fn build(&mut self, f: &[&str]) -> Vec<String> {
        let kind = if f[1] == "1" { EvmBlockKind::Big } else { EvmBlockKind::Small };
        let number: u64 = f[3].parse().unwrap();
        if self.blocks == 0 {
            // The parent of the first block is the empty header that the target's state begins with.
            self.engine.evm_state_mut().record_block_hash(number - 1, array(f[6]));
        }
        self.blocks += 1;
        let (config, mut exchange) = (ExecutorConfig::default(), Exchange::default());
        let (output, ran) = self
            .engine
            .build_evm_block_from_pools(
                kind,
                f[2].parse().unwrap(),
                config,
                &mut self.pools,
                None,
                &|_, _| false,
                &mut exchange,
            )
            .unwrap();
        let block = self.engine.evm_block_at(number).unwrap();
        let mut out = vec![format!(
            "block {} {} {} {} {} {} {}",
            f[1], f[2], block.number, block.base_fee_per_gas, block.gas_used, hex(&block.parent_hash), hex(&block.hash)
        )];
        let mut receipts = output.receipts.iter().peekable();
        for i in 0..ran.len() {
            match receipts.next_if(|(index, _)| *index == i) {
                Some((_, r)) => {
                    let kind = match r.exit {
                        ExitKind::Success => "success",
                        ExitKind::Revert => "revert",
                        ExitKind::Halt(_) => "halt",
                    };
                    let (spent, logs) = (r.gas_used + r.gas_refunded, r.logs.len());
                    out.push(format!("ran {kind} {spent} {} {logs}", r.gas_refunded));
                }
                None => out.push("refused".to_string()),
            }
        }
        for effect in &exchange.0 {
            out.push(match effect {
                L1Effect::Deposit { record, .. } => {
                    format!("deposit {} {} {} {}", hex(&record.context), record.token, record.amount, hex(&record.user))
                }
                L1Effect::CoreWriterAction { context, user, .. } => format!("action {} {}", hex(context), hex(user)),
            });
        }
        for (lane, pool) in [&self.pools.small, &self.pools.big].into_iter().enumerate() {
            for (sender, rows) in &pool.by_sender {
                let nonces: Vec<_> = rows.iter().map(|tx| tx.nonce.to_string()).collect();
                out.push(format!("left {lane} {} {}", hex(sender), nonces.join(",")));
            }
            out.push(format!("count {lane} {}", pool.count));
        }
        out
    }

    /// One changed account or slot of the target.
    fn change(&mut self, f: &[&str]) {
        let address = array(f[1]);
        if f[0] == "S" {
            let (key, value) = ((address, word(f[2]).to_be_bytes()), word(f[3]));
            if value.is_zero() {
                self.storage.remove(&key);
            } else {
                self.storage.insert(key, value);
            }
        } else if f[2] == "gone" {
            self.accounts.remove(&address);
        } else {
            let hash = if f[4] == "system" { [0; 32] } else { keccak256(&bytes(f[4])) };
            self.accounts.insert(address, (f[2].parse().unwrap(), f[3].parse().unwrap(), hash));
        }
    }

    /// Every account and slot of the node against those of the target.
    fn state_differences(&self) -> Vec<String> {
        let state = self.engine.evm_state();
        let mut out = Vec::new();
        let mine: Accounts = state
            .accounts()
            .filter(|(address, _)| !SYSTEM.contains(address))
            .map(|(address, a)| (*address, (a.nonce, a.balance, state.code_at(address).map_or(keccak256(b""), keccak256))))
            .collect();
        let theirs: Accounts = self.accounts.iter().filter(|(a, _)| !SYSTEM.contains(a)).map(|(a, v)| (*a, *v)).collect();
        for address in mine.keys().chain(theirs.keys()) {
            if mine.get(address) != theirs.get(address) {
                out.push(format!("account {}: {:?}, #115 {:?}", hex(address), mine.get(address), theirs.get(address)));
            }
        }
        for address in SYSTEM {
            // The code is another one; the target's list has an account from its first change on.
            let a = state.account(&address).map(|a| (a.nonce, a.balance)).unwrap();
            let b = self.accounts.get(&address).map_or((0, 0), |a| (a.0, a.1));
            if a != b {
                out.push(format!("system {}: {a:?}, #115 {b:?}", hex(&address)));
            }
        }
        let mine: BTreeMap<_, _> =
            state.storage().filter(|(_, v)| **v != [0; 32]).map(|(key, v)| (*key, U256::from_be_bytes(*v))).collect();
        for key in mine.keys().chain(self.storage.keys()) {
            let (a, b) = (mine.get(key), self.storage.get(key));
            if a != b {
                out.push(format!("slot {} {}: {a:?}, #115 {b:?}", hex(&key.0), hex(&key.1)));
            }
        }
        out
    }
}

/// Runs the chains and returns the numbers of chains, blocks and transactions and each difference.
fn replay(text: &str) -> (usize, usize, usize, Vec<String>) {
    let (mut chains, mut blocks, mut txs, mut failures) = (0, 0, 0, Vec::new());
    let mut lines = text.lines().peekable();
    let mut chain: Option<Chain> = None;
    while let Some(line) = lines.next() {
        let f: Vec<&str> = line.split(' ').collect();
        if f[0] == "chain" {
            chain = Some(Chain::new(f[1]));
            chains += 1;
            continue;
        }
        let c = chain.as_mut().unwrap();
        match f[0] {
            "a" => {
                let (address, code) = (array(f[1]), bytes(f[4]));
                let record =
                    EvmAccountRecord { nonce: f[2].parse().unwrap(), balance: f[3].parse().unwrap(), code_hash: [0; 32] };
                let hash = keccak256(&code);
                c.accounts.insert(address, (record.nonce, record.balance, hash));
                let mut state = c.engine.evm_state_mut();
                if code.is_empty() {
                    state.set_account(address, record);
                } else {
                    state.insert_code(hash, code);
                    state.set_account(address, EvmAccountRecord { code_hash: hash, ..record });
                }
            }
            "pool" => {
                let (lane, sender) = (if f[1] == "1" { EvmBlockKind::Big } else { EvmBlockKind::Small }, array(f[2]));
                let mut rows = Vec::new();
                while let Some(line) = lines.next_if(|line| line.starts_with("tx ")) {
                    rows.push(transaction(&line.split(' ').collect::<Vec<_>>()));
                }
                // 0x4210ce0 replaces the sender's rows.
                let pool = c.pools.pool_mut(lane);
                let added = rows.len() as u64;
                let old = pool.by_sender.insert(sender, rows).map_or(0, |rows| rows.len() as u64);
                pool.count = pool.count + added - old;
            }
            "block" => {
                blocks += 1;
                let mut want = vec![line.to_string()];
                while let Some(line) = lines
                    .next_if(|l| ["ran", "refused", "deposit", "action", "left", "count"].contains(&l.split(' ').next().unwrap()))
                {
                    // The reasons of refusals are compared in `transaction_execution_115`.
                    want.push(if line.starts_with("refused") { "refused".to_string() } else { line.to_string() });
                    txs += usize::from(line.starts_with('r'));
                }
                let have = c.build(&f);
                while let Some(line) = lines.next_if(|l| l.starts_with("A ") || l.starts_with("S ")) {
                    c.change(&line.split(' ').collect::<Vec<_>>());
                }
                let mut found: Vec<_> = have
                    .iter()
                    .zip(&want)
                    .filter(|(a, b)| a != b)
                    .map(|(a, b)| format!("  {a}\n  #115 {b}"))
                    .collect();
                if have.len() != want.len() {
                    found.push(format!("  {} lines, #115 {}", have.len(), want.len()));
                }
                found.extend(c.state_differences().into_iter().map(|d| format!("  {d}")));
                if !found.is_empty() {
                    failures.push(format!("{} block {}\n{}", c.name, f[3], found.join("\n")));
                }
            }
            "S" => c.change(&f), // what the installer of the system contracts left
            other => panic!("{other}"),
        }
    }
    (chains, blocks, txs, failures)
}

#[test]
fn blocks_built_from_the_pools_match_115() {
    let (chains, blocks, txs, failures) = replay(CHAINS);
    assert!(failures.is_empty(), "{} failures\n{}", failures.len(), failures.join("\n"));
    assert_eq!((chains, blocks, txs), (74, 346, 211));
}
