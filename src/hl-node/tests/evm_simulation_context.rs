//! Which state and block context the EVM RPC gives account reads and simulations, over loopback
//! HTTP. Expected values come from #115: `research/work-items/RE-012-i11361-simulation-context`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use evm_rpc::gas_price::{ParentGas, gas_price_quote};
use global_constants::ChainName;
use hl_node::block_actions::encode_payload;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::evm::interpreter::PrecompileResult;
use hl_node::evm::{
    EvmAccountRecord, ExecutorConfig, HyperEvmPrecompiles, HyperEvmSpecId, L1Effect, Precompiles, keccak256,
};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_staking::JailingTime;
use node115_staking::delegation::UserDelegation;
use serde_json::Value;

const ENV: &str =
    include_str!("../../../research/work-items/RE-012-i11361-simulation-context/env-vectors.tsv");
const OVERRIDES: &str =
    include_str!("../../../research/work-items/RE-012-i11361-simulation-context/override-vectors.tsv");

const NO_HASH: &str =
    include_str!("../../../research/work-items/RE-012-i11361-block-hash-miss/vectors.tsv");
const REFUSED: &str = include_str!(
    "../../../research/work-items/RE-012-i11361-precompile-failure-texts/vectors.tsv"
);
const OUT_OF_GAS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-out-of-gas-kinds/vectors.tsv");

const TIME_MS: u64 = 1_735_689_600_999;
const PROBE: [u8; 20] = [0x42; 20];
const USER: [u8; 20] = [0x43; 20];
/// NUMBER, TIMESTAMP, PREVRANDAO, GASLIMIT, BASEFEE, COINBASE, BLOBBASEFEE.
const OPCODES: [u8; 7] = [0x43, 0x42, 0x44, 0x45, 0x48, 0x41, 0x4a];
/// The vector column of each opcode word.
const COLUMNS: [usize; 7] = [2, 3, 8, 5, 6, 7, 9];

/// Returns the words of `OPCODES`, then `BLOCKHASH(calldata[0..32])`.
fn probe_code() -> Vec<u8> {
    let mut code = Vec::new();
    for (n, op) in OPCODES.iter().enumerate() {
        code.extend([*op, 0x60, 32 * n as u8, 0x52]);
    }
    code.extend([0x60, 0, 0x35, 0x40, 0x60, 0xe0, 0x52, 0x61, 1, 0, 0x60, 0, 0xf3]);
    code
}

struct Node {
    dir: std::path::PathBuf,
    server: Option<LocalHttpServer>,
    engine: Arc<RwLock<NodeEngine>>,
}

impl Node {
    fn start(label: &str, big_block: Option<u64>) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-sim-context-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
        for height in 1..=3 {
            eng.apply_block(NodeBlock {
                height,
                round: height,
                proposer_id: 0,
                tx_payload: encode_payload(TIME_MS, &[]).unwrap(),
                evm_kvs_writes: vec![],
            })
            .unwrap();
        }
        if let Some(fee) = big_block {
            let mut sink: Vec<L1Effect> = Vec::new();
            eng.build_big_evm_block_and_apply_l1_effects(
                1_700_000_000,
                fee,
                HyperEvmSpecId::Prague,
                ExecutorConfig::default(),
                &[],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();
        }
        let code = probe_code();
        let mut state = eng.evm_state_mut();
        state.set_contract(PROBE, keccak256(&code), code);
        state.sstore(PROBE, [0; 32], [7; 32]);
        state.set_account(USER, EvmAccountRecord { nonce: 5, balance: 99, code_hash: [0; 32] });
        drop(state);
        let engine = Arc::new(RwLock::new(eng));
        let server = LocalHttpServer::start(
            Arc::clone(&engine),
            HttpServerConfig {
                bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                serve_info: false,
                serve_evm_rpc: true,
            },
        )
        .unwrap();
        Self { dir, server: Some(server), engine }
    }

    fn rpc(&self, method: &str, params: &str) -> Value {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let addr = self.server.as_ref().unwrap().local_addr();
        let reply = http_post(addr, "/evm", &body).unwrap();
        assert_eq!(reply.status_code, 200, "{body}");
        serde_json::from_str(&reply.body).unwrap()
    }

    /// The probe's words as `0x` hex text of 32 bytes.
    fn probe(&self, block: &str, overrides: &str, hash_of: u64) -> Result<Vec<String>, i64> {
        let to = format_hex_20(&PROBE);
        let reply = self.rpc(
            "eth_call",
            &format!(r#"[{{"to":"{to}","data":"0x{hash_of:064x}"}},{block},null,{overrides}]"#),
        );
        match reply["result"].as_str() {
            Some(text) => Ok((0..8).map(|n| text[2 + 64 * n..66 + 64 * n].to_string()).collect()),
            None => Err(reply["error"]["code"].as_i64().unwrap()),
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        drop(self.server.take());
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn rows(text: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    text.lines().skip(1).map(|line| line.split('\t').collect())
}

fn word(value: u64) -> String {
    format!("{value:064x}")
}

#[test]
fn next_big_block_rules_of_115() {
    let mut big = 0;
    for row in rows(ENV) {
        let head: u64 = row[1].parse().unwrap();
        let time: i64 = row[2].parse().unwrap();
        assert_eq!(row[4], (head + 1).to_string());
        assert_eq!(row[5], time.max(0).to_string());
        let parent = (row[3] != "-").then(|| {
            let v: Vec<u64> = row[3].split(' ').map(|n| n.parse().unwrap()).collect();
            ParentGas { base_fee_per_gas: v[0], gas_limit: v[1], gas_used: v[2] }
        });
        assert_eq!(row[7], gas_price_quote(parent).unwrap().to_string(), "{row:?}");
        if row[0] == "1" {
            assert_eq!(row[6], "30000000");
            big += 1;
        }
    }
    assert_eq!(big, 10);
}

#[test]
fn simulations_run_in_the_next_big_block() {
    // The L1 height is 3 in both nodes; the EVM head is 0 in the first and 1 in the second.
    for (label, parent, head, fee) in
        [("none", None, 0, 100_000_000), ("big", Some(400_000_000), 1, 350_000_000)]
    {
        let node = Node::start(label, parent);
        let got = node.probe("null", "null", head).unwrap();
        assert_eq!(got[0], word(head + 1), "number: EVM head + 1");
        assert_eq!(got[1], word(TIME_MS / 1000), "timestamp: the state's block time");
        assert_eq!(got[2], word(0));
        assert_eq!(got[3], word(30_000_000));
        assert_eq!(got[4], word(fee));
        assert_eq!(got[5], word(0));
        assert_ne!(got[7], word(0), "the head's hash is in reach");
        let quote = node.rpc("eth_bigBlockGasPrice", "[]");
        assert_eq!(quote["result"], format!("0x{fee:x}"));
    }
}

#[test]
fn every_block_argument_reads_the_current_state() {
    let node = Node::start("argument", Some(100_000_000));
    let (user, probe) = (format_hex_20(&USER), format_hex_20(&PROBE));
    let call = format!(r#"{{"to":"{probe}"}}"#);
    let requests = [
        ("eth_getBalance", format!(r#""{user}""#), Some("0x63".to_string())),
        ("eth_getTransactionCount", format!(r#""{user}""#), Some("0x5".to_string())),
        ("eth_getCode", format!(r#""{probe}""#), None),
        ("eth_getStorageAt", format!(r#""{probe}","0x0""#), Some(format!("0x{}", "07".repeat(32)))),
        ("eth_call", call.clone(), None),
        ("eth_estimateGas", call, None),
    ];
    let hash = format!("0x{}", "ab".repeat(32));
    for (method, first, want) in &requests {
        let base = node.rpc(method, &format!("[{first}]"));
        assert!(base["result"].is_string(), "{method}: {base}");
        if let Some(want) = want {
            assert_eq!(base["result"], *want, "{method}");
        }
        for block in [
            "null".to_string(),
            r#""latest""#.into(),
            r#""earliest""#.into(),
            r#""pending""#.into(),
            r#""safe""#.into(),
            r#""0x0""#.into(),
            r#""0x3""#.into(),
            r#""0xffffffffffffffff""#.into(),
            format!(r#""{hash}""#),
            format!(r#"{{"blockHash":"{hash}","requireCanonical":true}}"#),
            r#"{"blockNumber":"0x1"}"#.into(),
        ] {
            assert_eq!(node.rpc(method, &format!("[{first},{block}]")), base, "{method} {block}");
        }
        // The argument is still decoded.
        for block in [r#""0xzz""#, "5", r#"{"blockNumber":"0x1","blockHash":"0x1"}"#] {
            let reply = node.rpc(method, &format!("[{first},{block}]"));
            assert_eq!(reply["error"]["code"], -32602, "{method} {block}: {reply}");
        }
    }
}

#[test]
fn block_overrides_match_115() {
    let node = Node::start("overrides", None);
    let base = node.probe("null", "null", 0).unwrap();
    let (mut accepted, mut refused, mut hashes) = (0, 0, 0);
    for row in rows(OVERRIDES) {
        let text = row[0];
        let got = node.probe(r#""latest""#, text, 0);
        if row[1] == "error" {
            assert_eq!(got, Err(-32602), "{text}");
            refused += 1;
            continue;
        }
        if row[2].len() > 18 {
            // Limit of this implementation: the interpreter's block number has 64 bits.
            assert_eq!(got, Err(-32000), "{text}");
            continue;
        }
        let got = got.unwrap_or_else(|code| panic!("{text}: {code}"));
        for (n, column) in COLUMNS.iter().enumerate() {
            let want = match row[*column] {
                "-" => base[n].clone(),
                hex => format!("{:0>64}", hex.strip_prefix("0x").unwrap()),
            };
            assert_eq!(got[n], want, "{text} opcode {:#x}", OPCODES[n]);
        }
        accepted += 1;
        for entry in row[10].split(' ').filter(|entry| *entry != "-") {
            let (number, hash) = entry.split_once("=0x").unwrap();
            // BLOCKHASH answers only below NUMBER, so the last u64 has no block that sees it.
            let Some(next) = number.parse::<u64>().unwrap().checked_add(1) else { continue };
            let with_number = text.replacen('{', &format!(r#"{{"number":{next},"#), 1);
            let got = node.probe("null", &with_number, next - 1).unwrap();
            assert_eq!(got[7], hash, "{with_number}");
            hashes += 1;
        }
    }
    assert_eq!((accepted, refused, hashes), (48, 21, 3));
}

/// #115 gives the Keccak-256 of the decimal block number for a hash it did not keep.
#[test]
fn block_hashes_that_were_not_kept_match_115() {
    let node = Node::start("no-hash", None);
    let mut cases = 0;
    for row in rows(NO_HASH) {
        let got = node.probe("null", &format!(r#"{{"number":{}}}"#, row[0]), row[1].parse().unwrap());
        assert_eq!(got.unwrap()[7], row[2], "NUMBER {} BLOCKHASH({})", row[0], row[1]);
        cases += 1;
    }
    assert_eq!(cases, NO_HASH.lines().count() - 1);
    assert!(cases > 50, "{cases}");
}

/// Returns `SLOAD(calldata[0..32])` and `BALANCE(calldata[0..32])`.
const READ: &str = "0x600035546000526000353160205260406000f3";
/// `SSTORE(0, 9)`.
const WRITE: &str = "0x6009600055";

#[test]
fn state_overrides_change_only_the_simulation() {
    let node = Node::start("state-overrides", None);
    let (probe, user) = (format_hex_20(&PROBE), format_hex_20(&USER));
    let slot = |n: u64| format!("0x{n:064x}");
    let read = |data: String, overrides: &str| {
        let reply = node.rpc("eth_call", &format!(r#"[{{"to":"{probe}","data":"{data}"}},null,{overrides}]"#));
        let text = reply["result"].as_str().unwrap_or_else(|| panic!("{overrides}: {reply}")).to_string();
        [&text[50..66], &text[114..]].map(|low| u64::from_str_radix(low, 16).unwrap())
    };
    let with = |rest: &str| format!(r#"{{"{probe}":{{"code":"{READ}"{rest}}}}}"#);

    // The node has a value in slot 0. `stateDiff` keeps the other slots, `state` does not.
    let kept = u64::from_be_bytes([7; 8]);
    for (rest, want) in [
        (String::new(), [kept, 0]),
        (format!(r#","stateDiff":{{"{}":"{}"}}"#, slot(1), slot(5)), [kept, 5]),
        (format!(r#","stateDiff":{{"{}":"{}"}}"#, slot(0), slot(5)), [5, 0]),
        (format!(r#","state":{{"{}":"{}"}}"#, slot(1), slot(5)), [0, 5]),
        (r#","state":{}"#.into(), [0, 0]),
        (r#","state":null"#.into(), [kept, 0]),
    ] {
        let overrides = with(&rest);
        assert_eq!([read(slot(0), &overrides)[0], read(slot(1), &overrides)[0]], want, "{overrides}");
    }

    // A second account in the same map: its balance is seen by BALANCE and pays for a transfer.
    let account = format!("0x{:0>64}", &user[2..]);
    assert_eq!(read(account.clone(), &with(""))[1], 99);
    let rich = format!(r#"{{"{probe}":{{"code":"{READ}"}},"{user}":{{"balance":100}}}}"#);
    assert_eq!(read(account, &rich)[1], 100);
    let transfer = |method: &str, overrides: &str| {
        let to = format_hex_20(&[0x55; 20]);
        node.rpc(method, &format!(r#"[{{"from":"{user}","to":"{to}","value":"0x64"}},null,{overrides}]"#))
    };
    for method in ["eth_call", "eth_estimateGas"] {
        assert_eq!(transfer(method, "null")["error"]["code"], -32003, "{method}");
        let reply = transfer(method, &format!(r#"{{"{user}":{{"balance":"0x64"}}}}"#));
        assert!(reply.get("result").is_some(), "{method}: {reply}");
    }

    // The estimate sees overridden storage: changing a value costs less than a new one.
    let estimate = |rest: &str| {
        let overrides = format!(r#"{{"{probe}":{{"code":"{WRITE}"{rest}}}}}"#);
        let reply = node.rpc("eth_estimateGas", &format!(r#"[{{"to":"{probe}"}},null,{overrides}]"#));
        let text = reply["result"].as_str().unwrap_or_else(|| panic!("{overrides}: {reply}"));
        u64::from_str_radix(&text[2..], 16).unwrap()
    };
    let (kept, cleared) = (estimate(""), estimate(r#","state":{}"#));
    assert!(kept + 15_000 < cleared, "{kept} {cleared}");

    // Refused overrides, with the texts of #115.
    for method in ["eth_call", "eth_estimateGas"] {
        for (fields, code, message) in [
            (r#""code":"0xef0100""#.to_string(), -32602, "Invalid bytecode: Eip7702 is not 23 bytes long".to_string()),
            (r#""state":{},"stateDiff":{}"#.into(), -32602, format!("account {probe} has both 'state' and 'stateDiff'")),
            // Limit of this implementation: the interpreter does not follow delegated code.
            (format!(r#""code":"0xef0100{}""#, &user[2..]), -32000, format!("{method} requires EVM state that is not loaded")),
        ] {
            let reply = node.rpc(method, &format!(r#"[{{"to":"{probe}"}},null,{{"{probe}":{{{fields}}}}}]"#));
            assert_eq!(reply["error"]["code"], code, "{method} {fields}: {reply}");
            assert_eq!(reply["error"]["message"], message, "{method} {fields}");
        }
    }

    // Nothing reached the node's state.
    let latest = |method: &str, rest: &str| node.rpc(method, &format!(r#"["{probe}"{rest}]"#))["result"].clone();
    assert_eq!(latest("eth_getStorageAt", r#","0x0""#), format!("0x{}", "07".repeat(32)));
    let code: String = probe_code().iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(latest("eth_getCode", ""), format!("0x{code}"));
}

/// The read precompiles look at the state of the node, directly or from a contract.
/// `research/work-items/RE-012-i11361-simulation-reads` and `RE-011-i3918-node-state-reads`.
#[test]
fn simulations_read_the_core_state() {
    let node = Node::start("reads", None);
    let of_user = format!("{}{}", "0".repeat(24), &format_hex_20(&USER)[2..]);
    let read = |suffix: &str| format!("0x{}{suffix}", "0".repeat(36));
    // A new node has neither tokens nor markets, and does not say that this one does not exist.
    for (suffix, data) in [("0801", format!("{of_user}{}", word(0))), ("0806", word(0))] {
        for method in ["eth_call", "eth_estimateGas"] {
            let reply = node.rpc(method, &format!(r#"[{{"to":"{}","data":"0x{data}"}}]"#, read(suffix)));
            assert_eq!(reply["error"]["code"], -32000, "{method} {suffix}: {reply}");
        }
    }
    {
        let mut engine = node.engine.write().unwrap();
        engine.perps_mut().balances.insert(USER, 77);
        let market = PerpMarket { name: "BTC".into(), sz_decimals: 5, margin_table: 30, oracle_px: 9, mark_px: 10 };
        engine.perps_mut().markets.push(market);
        engine.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
        engine.credit_spot_user_balance(USER, 0, 55).unwrap();
        engine.credit_staking_balance(USER, 33);
        // Until one second after 1970, with validator 7.
        let locked_until = JailingTime::new(JailingTime::EPOCH.major, 1, 0);
        let mut validator = [0; 20];
        validator[19] = 7;
        let stake = UserDelegation { amount: 20, locked_until };
        engine.delegations_mut().user_delegations.entry(USER).or_default().insert(validator, stake);
    }
    let call = |to: &str, data: &str| node.rpc("eth_call", &format!(r#"[{{"to":"{to}","data":"0x{data}"}}]"#));
    for (suffix, data, want) in [
        // A user without a position has the leverage of the margin table, but at most 20.
        ("0800", format!("{of_user}{}", word(0)), vec![0, 0, 0, 20, 0]),
        ("0801", format!("{of_user}{}", word(0)), vec![55, 0, 0]),
        ("0803", of_user.clone(), vec![77]),
        ("0804", of_user.clone(), vec![32, 1, 7, 20, 1_000]),
        ("0805", of_user.clone(), vec![20, 33, 0, 0]),
        ("0806", word(0), vec![10]),
        ("0807", word(0), vec![9]),
        ("0809", String::new(), vec![3]),
        ("080f", format!("{}{of_user}", word(0)), vec![77, 0, 0, 77]),
        ("0813", format!("{of_user}{}", word(0)), vec![0, 0, 0, 20, 0]),
    ] {
        let want = want.into_iter().map(word).collect::<String>();
        assert_eq!(call(&read(suffix), &data)["result"], format!("0x{want}"), "{suffix}");
        // A contract that hands its calldata to the precompile and returns the reply.
        let code = format!("0x3660006000376000600036600061{suffix}5afa503d6000803e3d6000f3");
        let to = format_hex_20(&PROBE);
        let reply = node.rpc(
            "eth_call",
            &format!(r#"[{{"to":"{to}","data":"0x{data}"}},"latest",{{"{to}":{{"code":"{code}"}}}}]"#),
        );
        assert_eq!(reply["result"], format!("0x{want}"), "{suffix} from a contract");
    }
    let bad_token = call(&read("0801"), &format!("{of_user}{}", word(9_999)));
    assert_eq!(bad_token["error"]["code"], -32003, "{bad_token}");
    // No reason, unlike a standard precompile (`0x2a6b20e`).
    assert_eq!(bad_token["error"]["message"], "EVM error: PrecompileError");
    // `0x0811` reads the lending positions, which this node does not keep.
    for method in ["eth_call", "eth_estimateGas"] {
        let reply = node.rpc(method, &format!(r#"[{{"to":"{}","data":"0x{of_user}{}"}}]"#, read("0811"), word(0)));
        assert_eq!(reply["error"]["code"], -32000, "{method} {reply}");
    }
}

/// Which opcode fails for which reason, with the text of the reason.
/// `research/work-items/RE-012-i11361-out-of-gas-kinds`.
#[test]
fn out_of_gas_kinds_match_115() {
    let node = Node::start("gas", None);
    let to = format_hex_20(&PROBE);
    let mut compared = 0;
    for row in rows(OUT_OF_GAS) {
        let opcode = u8::from_str_radix(&row[0][2..], 16).unwrap();
        let (offset, length) = (wide(row[2]), wide(row[3]));
        let zero = "0".repeat(64);
        // The operands in the order in which the opcode takes them, and its fixed price.
        let (operands, price) = match (opcode, row[1]) {
            (0x20, _) => (vec![offset, length], 30),
            (0x37 | 0x39 | 0x3e, _) | (0x5e, "MCOPY to") => (vec![offset, zero, length], 3),
            (0x5e, _) => (vec![zero, offset, length], 3),
            (0xa1, _) => (vec![offset, length, word(1)], 375),
            (0xf0, _) => (vec![zero, offset, length], 0),
            (0xf1, "CALL input") => {
                (vec![zero.clone(), zero.clone(), zero.clone(), offset, length, zero.clone(), zero], 100)
            }
            (0xf1, _) => {
                (vec![zero.clone(), zero.clone(), zero.clone(), zero.clone(), zero, offset, length], 100)
            }
            (0xf3 | 0xfd, _) => (vec![offset, length], 0),
            (0x51, _) => (vec![offset], 3),
            _ => (vec![offset, zero], 3),
        };
        let gas = 21_000 + 3 * operands.len() as u64 + price + row[4].parse::<u64>().unwrap();
        let pushes: String = operands.iter().rev().map(|word| format!("7f{word}")).collect();
        let code = format!(r#"{{"{to}":{{"code":"0x{pushes}{opcode:02x}00"}}}}"#);
        let reply = node.rpc("eth_call", &format!(r#"[{{"to":"{to}","gas":"{gas:#x}"}},"latest",{code}]"#));
        let want = match row[5] {
            // The vectors end where the operands are paid. CREATE and CALL have more to pay.
            "paid" if matches!(opcode, 0xf0 | 0xf1) => continue,
            "paid" if opcode == 0xfd => {
                assert_eq!(reply["error"]["code"], 3, "{row:?} {reply}");
                compared += 1;
                continue;
            }
            "paid" => {
                assert!(reply["error"].is_null(), "{row:?} {reply}");
                compared += 1;
                continue;
            }
            "0x20" => format!("out of gas: gas required exceeds: {gas}"),
            "0x21" => format!("out of gas: gas exhausted during memory expansion: {gas}"),
            "0x24" => format!("out of gas: invalid operand to an opcode: {gas}"),
            "0x2e" => "EVM error: OutOfOffset".to_string(),
            "0x35" => "EVM error: CreateInitCodeSizeLimit".to_string(),
            other => panic!("status {other}"),
        };
        assert_eq!(reply["error"]["message"], want, "{row:?}");
        compared += 1;
    }
    assert_eq!(compared, 3_108 - 47 - 53 - 53);

    // SHA-256 of nothing costs 60, the block height 1000 and 33 for each byte of output.
    for (precompile, price) in [("02", 60), ("0809", 2_056)] {
        let call = |gas: u64| {
            node.rpc("eth_call", &format!(r#"[{{"to":"0x{precompile:0>40}","gas":"{gas:#x}"}}]"#))
        };
        let gas = 21_000 + price;
        assert!(call(gas)["error"].is_null());
        assert_eq!(
            call(gas - 1)["error"]["message"],
            format!("out of gas: gas exhausted during precompiled contract execution: {}", gas - 1)
        );
    }
}

#[test]
fn refused_precompile_inputs_match_115() {
    let node = Node::start("refused", None);
    let mut compared = 0;
    for row in rows(REFUSED) {
        let to = format!("0x{}{}", "0".repeat(38), &row[0][2..]);
        let input = row[3].trim_matches('-');
        // The vectors of 0x0b to 0x11 come from the precompiles of Prague. #115 runs Cancun, where these are
        // accounts without code (RE-011-i3918-transaction-execution), so only `evm` can give the text.
        let suffix = u8::from_str_radix(&row[0][2..], 16).unwrap();
        if suffix > 0x0a {
            assert_eq!(node.rpc("eth_call", &format!(r#"[{{"to":"{to}","data":"0x{input}"}}]"#))["result"], "0x");
            let mut address = [0u8; 20];
            address[19] = suffix;
            let input: Vec<u8> =
                (0..input.len()).step_by(2).map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap()).collect();
            let mut prague = HyperEvmPrecompiles { spec: HyperEvmSpecId::Prague, read_provider: None };
            match prague.run(&address, &input, 30_000_000).unwrap() {
                PrecompileResult::Failed(Some(why)) => assert_eq!(why.text(), row[2], "{} {}", row[0], row[1]),
                other => panic!("{} {}: {other:?}", row[0], row[1]),
            }
            compared += 1;
            continue;
        }
        for method in ["eth_call", "eth_estimateGas"] {
            let reply = node.rpc(method, &format!(r#"[{{"to":"{to}","data":"0x{input}"}}]"#));
            assert_eq!(reply["error"]["code"], -32003, "{method} {} {}", row[0], row[1]);
            let want = format!("EVM error: PrecompileErrorWithContext(\"{}\")", row[2]);
            assert_eq!(reply["error"]["message"], want, "{method} {} {}", row[0], row[1]);
        }
        compared += 1;
    }
    assert_eq!(compared, 96);
}

/// A decimal number below 2^256 as a word. The vectors use small numbers and powers of two.
fn wide(text: &str) -> String {
    match text.parse::<u128>() {
        Ok(value) => format!("{value:064x}"),
        Err(_) => format!("8{}", "0".repeat(63)),
    }
}
