//! Whole transactions against node #115: every case of `RE-011-i3918-transaction-execution` ran through the
//! node's own `0x433dc40`, transaction fills and `0x433e7a0`; here the same inputs run through
//! [`BlockExecutor`]. Result, logs and the complete state after each transaction are compared.

use std::cell::Cell;
use std::collections::BTreeMap;

use evm::executor::AccessListItem;
use evm::system::IntegerReadInput;
use evm::gas::Mode13GasAdmission;
use evm::{
    keccak256, Address, BlockExecutor, EvmAccountRecord, EvmBlockKind, EvmDatabase, EvmStateAdapter, ExecError,
    ExecutorConfig, ExitKind, Halt, HyperEvmBlockEnv, HyperEvmPrecompiles, HyperEvmSpecId, ReadPrecompileProvider,
    Transaction, TxAdmissionError, TxEnvelope, TxKind, TxRejection, U256,
};

/// The same, but #115 ran its own state commit `0x38c3240`; `h` lines have the three hashes it kept.
const COMMITS: &str = include_str!("../../../research/work-items/RE-011-i3918-state-commit/commits.txt");
const CASES: &str = include_str!("../../../research/work-items/RE-011-i3918-transaction-execution/cases.txt");

struct NoCoreState;

/// The cases only ask for the price of touching `0x08xx`; none calls one.
impl ReadPrecompileProvider for NoCoreState {
    fn query_read_precompile(&self, _: u16, _: &[u8], _: Option<IntegerReadInput>) -> Result<Vec<u8>, String> {
        panic!("no case calls a read precompile")
    }
}

fn bytes(s: &str) -> Vec<u8> {
    let s = if s == "-" { "" } else { s };
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn address(s: &str) -> Address {
    bytes(s).try_into().unwrap()
}

fn word(s: &str) -> U256 {
    U256::from_be_slice(&bytes(&format!("{s:0>64}")))
}

fn decimal(s: &str) -> U256 {
    U256::from_u128(s.parse().unwrap())
}

/// The tag of revm's `InvalidTransaction` that #115 returns for each refusal.
fn refusal(r: &TxRejection) -> u32 {
    use TxRejection as R;
    match r {
        R::PriorityFeeAboveMaxFee => 0,
        R::Admission(TxAdmissionError::GasPriceBelowBaseFee { .. }) => 1,
        R::Admission(TxAdmissionError::ExceedsBlockGasLimit { .. }) => 2,
        R::IntrinsicGas(Mode13GasAdmission::InitialExceedsLimit) | R::Admission(TxAdmissionError::ZeroGasLimit) => 3,
        R::SenderHasCode => 5,
        R::InsufficientFunds => 6,
        R::NonceMax => 8,
        R::NonceTooHigh { .. } => 9,
        R::NonceTooLow { .. } => 10,
        R::InitCodeTooLarge(_) => 11,
        R::InvalidChainId { .. } => 12,
        other => panic!("no case has {other:?}"),
    }
}

/// The reasons of revm's `HaltReason` that a reconstructed halt stands for. Two pairs share a halt here:
/// 0.0 and 0.5 (the 2,300 gas rule of SSTORE), and opcodes that do not exist or belong to a later fork.
fn halts(h: &Halt) -> &'static [&'static str] {
    match h {
        Halt::OutOfGas => &["0.0", "0.5"],
        Halt::MemoryOutOfGas => &["0.2"],
        Halt::PrecompileOutOfGas => &["0.3"],
        Halt::InvalidOperand => &["0.4"],
        Halt::InvalidOpcode(0xfe) => &["2"],
        Halt::InvalidOpcode(_) => &["1", "4"],
        Halt::InvalidJump => &["3"],
        Halt::StackUnderflow => &["5"],
        Halt::StackOverflow => &["6"],
        Halt::OutOfOffset => &["7"],
        Halt::CreateCollision => &["8"],
        Halt::CreateContractSizeLimit => &["12"],
        Halt::CreateContractStartingWithEF => &["13"],
        _ => &[],
    }
}

type Rows = (BTreeMap<Address, (u64, String, Vec<u8>)>, BTreeMap<(Address, String), String>);

fn rows(st: &EvmStateAdapter) -> Rows {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let accounts = st
        .accounts()
        .map(|(a, r)| {
            let info = st.basic(a).unwrap();
            (*a, (r.nonce, r.balance.to_string(), st.code_by_hash(&info.code_hash).unwrap_or(&[]).to_vec()))
        })
        .collect();
    let storage = st.storage().map(|((a, k), v)| ((*a, hex(k)), hex(v))).collect();
    (accounts, storage)
}

/// Elements, bytes and SHA-256 of the 1,024 lanes, for accounts, contracts and storage.
fn hashes(state: &EvmStateAdapter) -> String {
    let h = state.lt_hashes();
    let row = |t: &evm::LtHash| {
        let digest: String = evm::sha256::sha256(&t.hash).iter().map(|x| format!("{x:02x}")).collect();
        format!("{} {} {digest}", t.n_elements, t.n_bytes)
    };
    format!("h {} {} {}", row(&h.accounts_hash), row(&h.contracts_hash), row(&h.storage_hash))
}

struct Replay {
    state: EvmStateAdapter,
    wanted: Rows,
    env: HyperEvmBlockEnv,
    cfg: ExecutorConfig,
    warm_extra: bool,
}

fn transaction(f: &[&str]) -> Transaction {
    let fee = decimal(f[7]);
    let kind = if f[4] == "-" { TxKind::Create } else { TxKind::Call(address(f[4])) };
    let mut tx = Transaction::legacy(
        address(f[3]), kind, f[2].parse().unwrap(), decimal(f[5]), bytes(f[9]), f[6].parse().unwrap(), fee,
    );
    if f[0] == "2" {
        tx.max_priority_fee_per_gas = decimal(f[8]);
    }
    if f[10] != "-" {
        tx.access_list = f[10]
            .split(',')
            .map(|row| {
                let mut parts = row.split(':');
                let address = address(parts.next().unwrap());
                AccessListItem { address, slots: parts.map(|k| word(k).to_be_bytes()).collect() }
            })
            .collect();
    }
    tx.envelope = Some(TxEnvelope {
        tx_type: f[0].parse().unwrap(),
        chain_id: (f[1] != "-").then(|| f[1].parse().unwrap()),
        y_parity: false,
        r: U256::ONE,
        s: U256::ONE,
    });
    tx
}

/// Runs the cases and returns the names of those that differ, with the first difference.
fn replay(cases: &'static str, adjust: fn(&mut Replay)) -> (usize, usize, Vec<String>) {
    // 1,024 nested calls of the unoptimized interpreter need more than a test thread's stack.
    std::thread::Builder::new().stack_size(1 << 30).spawn(move || run(cases, adjust)).unwrap().join().unwrap()
}

fn run(cases: &str, adjust: fn(&mut Replay)) -> (usize, usize, Vec<String>) {
    let core = NoCoreState;
    let (mut count, mut transactions, mut failures) = (0, 0, Vec::new());
    for text in cases.split("case ").skip(1) {
        count += 1;
        let mut lines = text.lines().peekable();
        let head: Vec<&str> = lines.next().unwrap().split(' ').collect();
        let kind = if head[4] == "1" { EvmBlockKind::Big } else { EvmBlockKind::Small };
        let (number, time) = (head[2].parse().unwrap(), head[3].parse().unwrap());
        let mut r = Replay {
            state: EvmStateAdapter::new(),
            wanted: Rows::default(),
            env: HyperEvmBlockEnv::build(number, time, kind, 0, HyperEvmSpecId::NODE_115, 0, 0, 0),
            cfg: ExecutorConfig { chain_id: head[1].parse().unwrap(), ..ExecutorConfig::default() },
            warm_extra: true,
        };
        while let Some(line) = lines.next_if(|l| l.starts_with("a ") || l.starts_with("s ")) {
            let f: Vec<&str> = line.split(' ').skip(1).collect();
            let who = address(f[0]);
            if line.starts_with('s') {
                r.state.sstore(who, word(f[1]).to_be_bytes(), word(f[2]).to_be_bytes());
                continue;
            }
            let code = bytes(f[3]);
            r.state.set_account(
                who,
                EvmAccountRecord { nonce: f[1].parse().unwrap(), balance: f[2].parse().unwrap(), code_hash: [0; 32] },
            );
            if !code.is_empty() {
                r.state.set_contract(who, keccak256(&code), code);
            }
        }
        r.wanted = rows(&r.state);
        adjust(&mut r);
        let mut precompiles =
            HyperEvmPrecompiles { spec: r.env.spec_id, read_provider: r.warm_extra.then_some(&core as _) };
        let warm = precompiles.warm_addresses();
        let failed = Cell::new(false);
        let mut fail = |what: String| {
            if !failed.replace(true) {
                failures.push(format!("{}: {what}", head[0]));
            }
        };
        let (env, cfg) = (r.env, r.cfg.clone());
        if let Some(line) = lines.next_if(|l| l.starts_with("h ")) {
            if hashes(&r.state) != line {
                fail(format!("first {}, #115 {line}", hashes(&r.state)));
            }
        }
        while let Some(line) = lines.next() {
            transactions += 1;
            let tx = transaction(&line.split(' ').skip(1).collect::<Vec<_>>());
            // The gas already used by the block is the builder's business (0x29a6b90), not 0x433e7a0's.
            let got = BlockExecutor::new(&mut r.state, env, cfg.clone()).transact(&tx, &mut precompiles, &warm);
            let w: Vec<&str> = lines.next().unwrap().split(' ').collect();
            let mut logs = Vec::new();
            while let Some(line) = lines.next_if(|l| l.starts_with("l ")) {
                let f: Vec<&str> = line.split(' ').collect();
                let topics: Vec<[u8; 32]> =
                    f[2].split(',').filter(|t| *t != "-").map(|t| bytes(t).try_into().unwrap()).collect();
                logs.push((address(f[1]), topics, bytes(f[3])));
            }
            while let Some(line) = lines.next_if(|l| l.starts_with("A ") || l.starts_with("S ")) {
                let f: Vec<&str> = line.split(' ').collect();
                let who = address(f[1]);
                if f[0] == "S" {
                    let key = (who, format!("{:0>64}", f[2]));
                    if f[3] == "0" {
                        r.wanted.1.remove(&key);
                    } else {
                        r.wanted.1.insert(key, format!("{:0>64}", f[3]));
                    }
                } else if f[2] == "gone" {
                    r.wanted.0.remove(&who);
                } else {
                    r.wanted.0.insert(who, (f[2].parse().unwrap(), f[3].into(), bytes(f[4])));
                }
            }
            match got {
                Err(ExecError::Rejected(why)) => {
                    if w[0] != "refused" || w[1] != refusal(&why).to_string() {
                        fail(format!("refused {why:?}, #115 {w:?}"));
                    }
                }
                Err(other) => fail(format!("{other:?}, #115 {w:?}")),
                Ok(_) if w[0] == "refused" => fail(format!("accepted, #115 {w:?}")),
                Ok(got) => {
                    let exit = match &got.exit {
                        ExitKind::Success => w[0] == "success",
                        ExitKind::Revert => w[0] == "revert",
                        ExitKind::Halt(Halt::PrecompileFailure(Some(why))) => {
                            w[0] == "halt" && w[1].strip_prefix("10:").map(bytes) == Some(why.text().into())
                        }
                        ExitKind::Halt(h) => w[0] == "halt" && halts(h).contains(&w[1]),
                    };
                    if !exit {
                        fail(format!("exit {:?}, #115 {} {}", got.exit, w[0], w[1]));
                    }
                    let number = |i: usize| w[i].parse::<u64>().unwrap();
                    let used = (number(2) - number(3)).max(number(4));
                    if (got.gas_used, got.gas_refunded) != (used, number(3)) {
                        fail(format!("gas {} refund {}, #115 {used} {}", got.gas_used, got.gas_refunded, w[3]));
                    }
                    let created = (w[6] != "-").then(|| address(w[6]));
                    // A receipt names the address only when the creation succeeded.
                    if got.contract_address.filter(|_| got.success()) != created.filter(|_| w[0] == "success") {
                        fail(format!("created {:?}, #115 {created:?}", got.contract_address));
                    }
                    if got.output != bytes(w[7]) {
                        fail(format!("output {:?}, #115 {}", got.output, w[7]));
                    }
                    let mine: Vec<_> = got.logs.into_iter().map(|l| (l.address, l.topics, l.data)).collect();
                    if mine != logs {
                        fail(format!("logs {mine:?}, #115 {logs:?}"));
                    }
                }
            }
            let now = rows(&r.state);
            if now != r.wanted {
                let mut text = String::new();
                for k in now.0.keys().chain(r.wanted.0.keys()) {
                    if now.0.get(k) != r.wanted.0.get(k) {
                        text = format!("{:02x?}: {:?}, #115 {:?}", &k[..2], now.0.get(k), r.wanted.0.get(k));
                    }
                }
                for k in now.1.keys().chain(r.wanted.1.keys()) {
                    if now.1.get(k) != r.wanted.1.get(k) {
                        text += &format!(" {:02x?}[{}]: {:?}, #115 {:?}", &k.0[..2], k.1, now.1.get(k), r.wanted.1.get(k));
                    }
                }
                fail(format!("state {text}"));
                break;
            }
            if let Some(line) = lines.next_if(|l| l.starts_with("h ")) {
                if hashes(&r.state) != line {
                    fail(format!("{}, #115 {line}", hashes(&r.state)));
                }
            }
        }
    }
    (count, transactions, failures)
}

#[test]
fn transactions_match_115() {
    let (cases, transactions, failures) = replay(CASES, |_| {});
    assert!(failures.is_empty(), "{} failures\n{}", failures.len(), failures.join("\n"));
    assert_eq!((cases, transactions), (2237, 2750));
}

#[test]
fn state_hashes_match_115() {
    let (cases, transactions, failures) = replay(COMMITS, |_| {});
    assert!(failures.is_empty(), "{} failures\n{}", failures.len(), failures.join("\n"));
    assert_eq!((cases, transactions), (350, 477));
}

/// Each rule that this packet settled is visible in the cases.
#[test]
fn other_rules_do_not_match() {
    let other: [(&str, fn(&mut Replay)); 5] = [
        ("tips disappear", |r| r.cfg.credit_priority_fee = false),
        ("Prague", |r| r.env.spec_id = HyperEvmSpecId::Prague),
        ("Paris", |r| r.env.spec_id = HyperEvmSpecId::Paris),
        ("chain ID 1", |r| r.cfg.chain_id = 1),
        ("read precompiles are cold", |r| r.warm_extra = false),
    ];
    for (name, adjust) in other {
        assert!(!replay(CASES, adjust).2.is_empty(), "{name}");
    }
}
