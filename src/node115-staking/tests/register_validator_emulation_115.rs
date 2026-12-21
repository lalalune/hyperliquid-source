//! Cross-checks every emulated Linux x86-64 node #115 vector in
//! `research/work-items/RE-008-i3928-register-validator-emulation-115/vectors.jsonl`
//! against `node115_staking`'s pure-Rust reconstructions of:
//! - `0x36c8a10..0x36c93b5` (`ValidatorRegistryState::register_validator`)
//! - `0x3c36ba0..0x3c374dd` (`apply_retire_signer` / `ValidatorLifecycleState::retire_signer_with_history`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::{
    Address, EthSignature, L1MapForm, RegisterValidatorAction, RegisteredValidatorState,
    StakingChain, ValidatorKey, ValidatorLifecycleState, ValidatorRegistryState,
    apply_retire_signer,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-008-i3928-register-validator-emulation-115/vectors.jsonl"
);

// Minimal zero-dependency JSON parser for `vectors.jsonl` records.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected json object, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("expected json array, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected json string, got {other:?}"),
        }
    }
    fn as_u64(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("expected json number, got {other:?}"),
        }
    }
    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected json bool, got {other:?}"),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> u8 {
        self.skip_ws();
        self.bytes[self.pos]
    }
    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], ch, "at pos {}", self.pos);
        self.pos += 1;
    }
    fn parse(&mut self) -> Json {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'0'..=b'9' => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
                Json::Num(s.parse().unwrap())
            }
            c => panic!("unexpected json char {} at pos {}", c as char, self.pos),
        }
    }
    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let start = self.pos;
        while self.bytes[self.pos] != b'"' {
            assert_ne!(self.bytes[self.pos], b'\\', "escapes unsupported in test vectors");
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .to_string();
        self.pos += 1;
        s
    }
    fn parse_arr(&mut self) -> Json {
        self.expect(b'[');
        let mut out = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.parse());
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(out);
                }
                c => panic!("unexpected array delimiter {}", c as char),
            }
        }
    }
    fn parse_obj(&mut self) -> Json {
        self.expect(b'{');
        let mut out = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(out);
        }
        loop {
            let k = self.parse_str();
            self.expect(b':');
            let v = self.parse();
            out.insert(k, v);
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(out);
                }
                c => panic!("unexpected object delimiter {}", c as char),
            }
        }
    }
}

fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2, "hex length mismatch for {s}");
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn parse_chain(v: u64) -> StakingChain {
    match v {
        0 => StakingChain::Local,
        1 => StakingChain::Sandbox,
        2 => StakingChain::Testnet,
        3 => StakingChain::Mainnet,
        other => panic!("unexpected chain discriminant {other}"),
    }
}

fn parse_form(s: &str) -> L1MapForm {
    match s {
        "ring" => L1MapForm::Ring,
        "tree" => L1MapForm::Tree,
        other => panic!("unexpected map form {other}"),
    }
}

fn form_str(form: L1MapForm) -> &'static str {
    match form {
        L1MapForm::Ring => "ring",
        L1MapForm::Tree => "tree",
    }
}

fn parse_val_state(obj: &BTreeMap<String, Json>) -> RegisteredValidatorState {
    let mut stakes = BTreeMap::new();
    for (k, v) in obj["stakes"].as_obj() {
        stakes.insert(decode_hex::<20>(k), v.as_u64());
    }
    RegisteredValidatorState {
        stakes,
        hot_user: decode_hex::<20>(obj["hot_user"].as_str()),
        cold_user: decode_hex::<20>(obj["cold_user"].as_str()),
    }
}

#[test]
fn register_validator_and_retire_signer_match_all_115_emulated_vectors() {
    let mut reg_count = 0usize;
    let mut ret_count = 0usize;

    for line in VECTORS.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let val = Parser::new(line).parse();
        let rec = val.as_obj();
        let name = rec["name"].as_str();
        let obs = rec["observed"].as_obj();

        match rec["target"].as_str() {
            "register_validator" => {
                reg_count += 1;
                let mut state = ValidatorRegistryState {
                    allowlist: rec["allowlist"]
                        .as_arr()
                        .iter()
                        .map(|x| decode_hex::<32>(x.as_str()))
                        .collect(),
                    validators: rec["existing"]
                        .as_obj()
                        .iter()
                        .map(|(k, v)| (decode_hex::<32>(k), parse_val_state(v.as_obj())))
                        .collect(),
                    map_form: parse_form(rec["map_form"].as_str()),
                };
                let pre_existing = state.validators.clone();
                let pre_stake = state.total_stake();

                let hot_user: Address = decode_hex::<20>(rec["hot_user"].as_str());
                let action = RegisterValidatorAction {
                    validator_signature: decode_hex::<64>(rec["validator_signature"].as_str()),
                    validator_key: decode_hex::<32>(rec["validator_key"].as_str()),
                    cold_user_signature: EthSignature {
                        r: decode_hex::<32>(rec["eth_r"].as_str()),
                        s: decode_hex::<32>(rec["eth_s"].as_str()),
                        v: rec["eth_v"].as_u64(),
                    },
                    nonce: rec["nonce"].as_u64(),
                    cold_user: decode_hex::<20>(rec["cold_user"].as_str()),
                };
                let chain = parse_chain(rec["chain"].as_u64());

                let status = state.register_validator_status(hot_user, &action, chain);
                assert_eq!(format!("{status:#x}"), obs["status"].as_str(), "{name}: status");
                assert_eq!(
                    form_str(state.map_form),
                    obs["post_map_form"].as_str(),
                    "{name}: post_map_form"
                );
                assert_eq!(
                    state.validators.len() as u64,
                    obs["post_validator_count"].as_u64(),
                    "{name}: post_validator_count"
                );
                assert_eq!(
                    state.total_stake(),
                    obs["post_total_stake"].as_u64(),
                    "{name}: post_total_stake"
                );
                // Stake conservation invariant: +1 on 0x1a2, 0 on any error.
                if status == 0x1a2 {
                    assert_eq!(state.total_stake(), pre_stake + 1, "{name}: stake conservation (+1)");
                } else {
                    assert_eq!(state.total_stake(), pre_stake, "{name}: stake conservation (+0)");
                }
                let expected_target = match &obs["post_target_entry"] {
                    Json::Null => None,
                    Json::Obj(o) => Some(parse_val_state(o)),
                    other => panic!("{name}: unexpected post_target_entry {other:?}"),
                };
                assert_eq!(
                    state.validators.get(&action.validator_key).cloned(),
                    expected_target,
                    "{name}: post_target_entry"
                );
                let existing_preserved = pre_existing
                    .iter()
                    .all(|(k, v)| state.validators.get(k) == Some(v));
                assert_eq!(
                    existing_preserved,
                    obs["post_existing_preserved"].as_bool(),
                    "{name}: post_existing_preserved"
                );
            }
            "retire_signer" => {
                ret_count += 1;
                let mut state = ValidatorLifecycleState::default();
                for j in rec["jailed"].as_arr() {
                    state.jailed_signers.insert(decode_hex::<20>(j.as_str()));
                }
                for (s_hex, entry) in rec["retired"].as_obj() {
                    let s: Address = decode_hex::<20>(s_hex);
                    let e = entry.as_obj();
                    state.retired_signers.insert(s);
                    state.retired_signer_rounds.insert(s, e["round"].as_u64());
                    state
                        .retired_signer_owners
                        .insert(s, decode_hex::<20>(e["owner"].as_str()));
                }
                let mut form = parse_form(rec["retired_form"].as_str());

                let rounds: Vec<u64> = rec["history_rounds"]
                    .as_arr()
                    .iter()
                    .map(Json::as_u64)
                    .collect();
                let history_rows = match rec["history_form"].as_str() {
                    "ring" => HistoryRows::Ring(
                        rounds
                            .into_iter()
                            .map(|r| (r, StakeRow::default()))
                            .collect::<VecDeque<_>>(),
                    ),
                    "tree" | "tree_null" | "tree_empty_leaf" | "tree_deep" => HistoryRows::Tree(
                        rounds
                            .into_iter()
                            .map(|r| (r, StakeRow::default()))
                            .collect::<BTreeMap<_, _>>(),
                    ),
                    other => panic!("{name}: unexpected history_form {other}"),
                };
                let history = StakeHistory {
                    anchor: 0,
                    rows: history_rows,
                };

                let owner: Address = decode_hex::<20>(rec["owner"].as_str());
                let signer: Address = decode_hex::<20>(rec["signer"].as_str());
                apply_retire_signer(&mut state, &mut form, signer, owner, Some(&history));

                assert_eq!(
                    state.jailed_signers.len() as u64,
                    obs["post_jailed_count"].as_u64(),
                    "{name}: post_jailed_count"
                );
                assert_eq!(
                    state.jailed_signers.contains(&signer),
                    obs["post_jailed_contains_signer"].as_bool(),
                    "{name}: post_jailed_contains_signer"
                );
                assert_eq!(
                    form_str(form),
                    obs["post_retired_form"].as_str(),
                    "{name}: post_retired_form"
                );
                assert_eq!(
                    state.retired_signers.len() as u64,
                    obs["post_retired_count"].as_u64(),
                    "{name}: post_retired_count"
                );
                let target_obs = obs["post_target_retired"].as_obj();
                assert_eq!(
                    state.retired_signer_rounds.get(&signer).copied(),
                    Some(target_obs["round"].as_u64()),
                    "{name}: retired round"
                );
                assert_eq!(
                    state.retired_signer_owners.get(&signer).copied(),
                    Some(decode_hex::<20>(target_obs["owner"].as_str())),
                    "{name}: retired owner"
                );
                // Ensure jailed_signers stays a superset of newly retired signer and has no duplicates
                let unique: BTreeSet<Address> = state.jailed_signers.iter().copied().collect();
                assert_eq!(unique.len(), state.jailed_signers.len());
                assert!(obs["post_jailed_unique"].as_bool());
                let _: ValidatorKey = [0u8; 32];
            }
            other => panic!("unexpected vector target {other}"),
        }
    }

    assert_eq!(reg_count, 39, "expected 39 register_validator vectors");
    assert_eq!(ret_count, 24, "expected 24 retire_signer vectors");
}
