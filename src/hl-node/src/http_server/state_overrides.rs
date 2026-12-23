//! The state override parameter of `eth_call` and `eth_estimateGas`, as #115 reads it (`0x22a9ef0`)
//! and applies it to the account cache of the simulation (`0x2a2ffe0`, `0x2950340`).
//!
//! An unknown or repeated field is an error, a repeated account replaces the earlier one, and an
//! array gives the fields in order. `state` replaces the storage and `stateDiff` changes the given
//! slots; both together are an error. `movePrecompileToAddress` is read and has no effect. Vectors:
//! `RE-012-i11361-state-overrides`.

use std::collections::BTreeMap;
use std::fmt;

use evm::db_adapter::{AccountInfo, EvmDatabase, KECCAK_EMPTY};
use evm::{Address, B256, U256, keccak256};
use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

use super::block_overrides::{Fixed, Quantity, Quantity64};

/// Hex text with an optional `0x`, or a JSON array of bytes.
struct Code(Vec<u8>);

impl<'de> Deserialize<'de> for Code {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Code;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Code, E> {
                let bytes = evm_rpc::decode_raw_tx_hex(text.as_bytes());
                bytes.map(Code).map_err(|_| E::custom("invalid hex text"))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Code, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element()? {
                    bytes.push(byte);
                }
                Ok(Code(bytes))
            }
        }
        deserializer.deserialize_any(V)
    }
}

type Slots = BTreeMap<Fixed<32>, Fixed<32>>;

/// Fields in the order of the array form.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
struct AccountOverride {
    balance: Option<Quantity>,
    nonce: Option<Quantity64>,
    code: Option<Code>,
    state: Option<Slots>,
    state_diff: Option<Slots>,
    move_precompile_to_address: Option<Fixed<20>>,
}

#[derive(Deserialize, Default)]
pub(super) struct StateOverrides(BTreeMap<Fixed<20>, AccountOverride>);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum OverrideError {
    /// Refused by #115 as invalid parameters, with its text.
    Invalid(String),
    /// Delegated code (EIP-7702), which #115 accepts and `src/evm` cannot follow.
    Delegation,
}

/// An account as the simulation finds it.
pub(super) struct OverriddenAccount {
    pub(super) info: AccountInfo,
    /// Slots without a row read as zero instead of coming from the state.
    pub(super) storage_cleared: bool,
    pub(super) storage: BTreeMap<B256, B256>,
}

#[derive(Default)]
pub(super) struct StateOverlay {
    pub(super) accounts: BTreeMap<Address, OverriddenAccount>,
    pub(super) codes: BTreeMap<B256, Vec<u8>>,
}

impl StateOverrides {
    /// Accounts are taken in address order; #115 takes them in the order of a randomly seeded hash
    /// map, so only which of several errors it reports can differ.
    pub(super) fn apply(&self, db: &impl EvmDatabase) -> Result<StateOverlay, OverrideError> {
        let mut overlay = StateOverlay::default();
        for (Fixed(address), change) in &self.0 {
            let mut info = db.basic(address).unwrap_or_else(AccountInfo::empty);
            if let Some(Quantity64(nonce)) = change.nonce {
                info.nonce = nonce;
            }
            if let Some(Code(code)) = &change.code {
                check_code(code)?;
                info.code_hash = keccak256(code);
                overlay.codes.insert(info.code_hash, code.clone());
            }
            if let Some(Quantity(balance)) = change.balance {
                info.balance = balance;
            }
            if info.code_hash == [0; 32] {
                info.code_hash = KECCAK_EMPTY;
            }
            let (storage_cleared, slots) = match (&change.state, &change.state_diff) {
                (Some(_), Some(_)) => {
                    let address = crate::engine::format_hex_20(address);
                    let text = format!("account {address} has both 'state' and 'stateDiff'");
                    return Err(OverrideError::Invalid(text));
                }
                (Some(slots), None) => (true, Some(slots)),
                // 0x2a30931..0x2a309c9: new slots of an empty account mark it as created.
                (None, Some(slots)) => (info.is_empty() && !slots.is_empty(), Some(slots)),
                (None, None) => (false, None),
            };
            let _ = &change.move_precompile_to_address;
            let storage = slots.into_iter().flatten().map(|(Fixed(key), Fixed(value))| (*key, *value));
            let account = OverriddenAccount { info, storage_cleared, storage: storage.collect() };
            overlay.accounts.insert(*address, account);
        }
        Ok(overlay)
    }
}

/// `0x2a3055e..0x2a30fae`: code that starts with `ef01` must be a delegation of version 0.
fn check_code(code: &[u8]) -> Result<(), OverrideError> {
    if !code.starts_with(&[0xef, 0x01]) {
        return Ok(());
    }
    let refused = |text: &str| Err(OverrideError::Invalid(format!("Invalid bytecode: {text}")));
    if code.len() != 23 {
        return refused("Eip7702 is not 23 bytes long");
    }
    if code[2] != 0 {
        return refused("Unsupported Eip7702 version.");
    }
    Err(OverrideError::Delegation)
}

impl OverriddenAccount {
    /// The value of a slot, or `None` when the state has it.
    pub(super) fn slot(&self, key: &U256) -> Option<U256> {
        match self.storage.get(&key.to_be_bytes()) {
            Some(value) => Some(U256::from_be_bytes(*value)),
            None => self.storage_cleared.then_some(U256::ZERO),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READER: &str =
        include_str!("../../../../research/work-items/RE-012-i11361-state-overrides/reader-vectors.tsv");
    const APPLY: &str =
        include_str!("../../../../research/work-items/RE-012-i11361-state-overrides/apply-vectors.tsv");
    const ADDRESS: &str = "0102030405060708090a0b0c0d0e0f1011121314";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn slots(slots: &Slots) -> String {
        let pairs: Vec<_> = slots.iter().map(|(k, v)| format!("{}:{}", hex(&k.0), hex(&v.0))).collect();
        pairs.join(",")
    }

    /// The same text as `shown` of the packet's verify.py.
    fn shown(map: &StateOverrides) -> String {
        let mut out = Vec::new();
        for (address, row) in &map.0 {
            let mut parts = vec![hex(&address.0)];
            let mut add = |name: &str, value: Option<String>| {
                parts.extend(value.map(|value| format!("{name}={value}")));
            };
            add("balance", row.balance.as_ref().map(|v| hex(&v.0.to_be_bytes())));
            add("nonce", row.nonce.as_ref().map(|v| v.0.to_string()));
            add("code", row.code.as_ref().map(|v| hex(&v.0)));
            add("state", row.state.as_ref().map(slots));
            add("stateDiff", row.state_diff.as_ref().map(slots));
            let moved = row.move_precompile_to_address.as_ref();
            add("movePrecompileToAddress", moved.map(|v| hex(&v.0)));
            out.push(parts.join(" "));
        }
        if out.is_empty() { "{}".into() } else { out.join(";") }
    }

    #[test]
    fn reads_as_115_does() {
        let (mut read, mut refused) = (0, 0);
        for line in READER.lines().skip(1) {
            let (text, want) = line.split_once('\t').unwrap();
            // #115 leaves a rest of the text to the caller; serde_json refuses it, and no text has one.
            let got = match serde_json::from_str::<Option<StateOverrides>>(text) {
                Ok(map) => map.as_ref().map_or("null".to_string(), shown),
                Err(_) => "error".to_string(),
            };
            assert_eq!(got, want, "{text}");
            if want == "error" { refused += 1 } else { read += 1 }
        }
        assert_eq!((read, refused), (51, 51));
    }

    struct Store(Option<AccountInfo>);

    impl EvmDatabase for Store {
        fn basic(&self, _: &Address) -> Option<AccountInfo> {
            self.0.clone()
        }
        fn code_by_hash(&self, _: &B256) -> Vec<u8> {
            Vec::new()
        }
        fn storage(&self, _: &Address, _: &U256) -> U256 {
            U256::ZERO
        }
        fn block_hash(&self, _: u64) -> B256 {
            [0; 32]
        }
    }

    #[test]
    fn applies_as_115_does() {
        let account = |balance, nonce, code_hash| {
            Some(AccountInfo { balance: U256::from_u64(balance), nonce, code_hash })
        };
        let (mut applied, mut refused, mut delegated) = (0, 0, 0);
        for line in APPLY.lines().skip(1) {
            let row: Vec<&str> = line.split('\t').collect();
            let store = Store(match row[0] {
                "absent" => None,
                "funded" => account(1000, 3, KECCAK_EMPTY),
                "contract" => account(7, 1, [0x11; 32]),
                "empty" => account(0, 0, KECCAK_EMPTY),
                "empty, zero hash" => account(0, 0, [0; 32]),
                "nonce only" => account(0, 1, KECCAK_EMPTY),
                other => panic!("{other}"),
            });
            let body = if row[1] == "-" { "" } else { row[1] };
            let text = format!(r#"{{"0x{ADDRESS}":{{{body}}}}}"#);
            let map: StateOverrides = serde_json::from_str(&text).unwrap();
            let result = map.apply(&store);
            if row[8] == "1" {
                assert_eq!(result.err(), Some(OverrideError::Delegation), "{line}");
                delegated += 1;
                continue;
            }
            let error = match row[2] {
                "ok" => None,
                "invalid length" => Some("Invalid bytecode: Eip7702 is not 23 bytes long".to_string()),
                "unsupported version" => Some("Invalid bytecode: Unsupported Eip7702 version.".to_string()),
                both => {
                    let address = both.strip_prefix("both ").unwrap();
                    Some(format!("account 0x{address} has both 'state' and 'stateDiff'"))
                }
            };
            if let Some(text) = error {
                assert_eq!(result.err(), Some(OverrideError::Invalid(text)), "{line}");
                refused += 1;
                continue;
            }
            let overlay = result.unwrap_or_else(|error| panic!("{line}: {error:?}"));
            let (address, got) = overlay.accounts.first_key_value().unwrap();
            assert_eq!(hex(address), ADDRESS);
            assert_eq!(if got.storage_cleared { "storage cleared" } else { "touched" }, row[3], "{line}");
            assert_eq!(hex(&got.info.balance.to_be_bytes()), row[4], "{line}");
            assert_eq!(got.info.nonce.to_string(), row[5], "{line}");
            assert_eq!(hex(&got.info.code_hash), row[6], "{line}");
            if row[7] != "-" && map.0.values().any(|change| change.code.is_some()) {
                assert_eq!(format!("0x{}", hex(&overlay.codes[&got.info.code_hash])), row[7], "{line}");
            }
            let pairs: Vec<_> = got.storage.iter().map(|(k, v)| format!("{}:{}", hex(k), hex(v))).collect();
            assert_eq!(if pairs.is_empty() { "-".into() } else { pairs.join(",") }, row[9], "{line}");
            applied += 1;
        }
        assert_eq!((applied, refused, delegated), (108, 36, 6));
    }
}
