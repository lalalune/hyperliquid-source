//! The validator-only block of the #115 startup pollers `0x2aeaef0` and
//! `0x2cb6500` (`node/src/hl_node.rs:444..453`). Only `run-validator` reaches
//! it; `run-non-validator` jumps over it (RE-012-i3927-poller-mode-partition).
//!
//! 1. `0x2c7ee90` builds the `node_config.json` tracker: whole-second mtime
//!    (`0x15027d0`), then `read_from_file::<ValidatorConfig>` (`0x26a3270`).
//!    Either error panics: `failed to load node config` (`hl_node.rs:444:43`).
//! 2. The 32 bytes of `ValidatorConfig.key` go to the key parser `0x15ae7f0`
//!    and the address derivation `0x16a22e0`. A bad key panics with
//!    `invalid validator wallet key` (`hl_node.rs:446:56`).
//! 3. On chain byte 3 (Mainnet) an address outside static `0x64fdbb0` must
//!    have none of the five writers and no user-clearinghouse-states value
//!    (`assert!` at `hl_node.rs:453:17`).
//!
//! The JSON decoder of `ValidatorConfig` (`0x52633c0`) requires `key`, gives
//! `sentry_ips` an empty default, rejects either field twice and rejects more
//! than two sentry addresses (RE-012-i3927-validator-config-policy).

use std::fmt;
use std::net::Ipv4Addr;
use std::path::Path;

use global_constants::ChainName;
use l1_shared::chain_ext::GATED_TAG3_ADDRESSES;
use node115_startup_output::OutputSettings;
use serde::Deserialize;

use crate::wallet::{InvalidKey, secret_key_to_address};

/// The hex visitor `0x4ef71b0` strips one `0x`, requires exactly 64 more
/// bytes and decodes them with `from_hex_raw` (GOT `0x64e0bd0`): the
/// `impl-serde` 0.4 fixed-hash decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key(pub [u8; 32]);

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut bytes = [0u8; 32];
        impl_serde::serialize::deserialize_check_len(
            deserializer,
            impl_serde::serialize::ExpectedLen::Exact(&mut bytes),
        )?;
        Ok(Self(bytes))
    }
}

/// At most two IPv4 sentry addresses; the 37-byte message at `0x937be8` is
/// tested after the vector is read (`cmp rax, 3` in `0x52633c0`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<Ipv4Addr>")]
pub struct SentryIps(pub Vec<Ipv4Addr>);

impl TryFrom<Vec<Ipv4Addr>> for SentryIps {
    type Error = &'static str;

    fn try_from(ips: Vec<Ipv4Addr>) -> Result<Self, Self::Error> {
        if ips.len() > 2 {
            return Err("SentryIps can only have at most 2 IPs");
        }
        Ok(Self(ips))
    }
}

/// `struct ValidatorConfig` with fields `key` and `sentry_ips`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ValidatorConfig {
    pub key: Key,
    #[serde(default)]
    pub sentry_ips: SentryIps,
}

/// An error of the tracker constructor. Its Debug is the message, as the
/// `anyhow::Error` the target passes to `unwrap_failed` prints it.
pub struct LoadError(String);

impl fmt::Debug for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `{cham_dir}/hyperliquid_data/node_config.json` (template `0x4415b4`).
pub fn node_config_path(cham_dir: &str) -> String {
    format!("{cham_dir}/hyperliquid_data/node_config.json")
}

/// The constructor's two failing steps: the modification time, then
/// `read_from_file` (`missing file: ` when the path is not a file, else
/// the JSON reader; the name always ends in `.json`).
pub fn load_node_config(path: &str) -> Result<ValidatorConfig, LoadError> {
    node115_base::time::modified_time(path).map_err(|err| LoadError(err.to_string()))?;
    if !Path::new(path).is_file() {
        return Err(LoadError(format!("missing file: {path}")));
    }
    let text = std::fs::read_to_string(path).map_err(|err| LoadError(format!("read_to_string: {path}: {err}")))?;
    serde_json::from_str(&text).map_err(|err| LoadError(format!("serde_json::from_str: {path}: {err}")))
}

/// The writer inputs of the `hl_node.rs:453` assertion: poller bytes
/// `+0x60..+0x64` and the Option word `+0x78`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteFlags {
    pub write_trades: bool,
    pub write_fills: bool,
    pub write_raw_book_diffs: bool,
    pub write_order_statuses: bool,
    pub write_misc_events: bool,
    pub user_clearinghouse_states: bool,
}

impl WriteFlags {
    pub fn from_settings(settings: &OutputSettings) -> Self {
        let on = |name| settings.enabled_writer_names().any(|n| n == name);
        Self {
            write_trades: on("node_trades"),
            write_fills: on("node_fills"),
            write_raw_book_diffs: on("node_raw_book_diffs"),
            write_order_statuses: on("node_order_statuses"),
            write_misc_events: on("misc_events"),
            user_clearinghouse_states: settings.user_clearinghouse_states.is_some(),
        }
    }

    /// The asserted expression (decision `0x2aeba5f`).
    pub fn assertion_holds(self) -> bool {
        !self.write_trades
            && !self.write_fills
            && !self.write_raw_book_diffs
            && !self.write_order_statuses
            && !self.write_misc_events
            && !self.user_clearinghouse_states
    }
}

/// Whether the chain test and exemption loop reach the assertion: only on
/// Mainnet, and only for an address outside static `0x64fdbb0`.
pub fn assertion_applies(chain: ChainName, address: &[u8; 20]) -> bool {
    chain == ChainName::Mainnet && !GATED_TAG3_ADDRESSES.contains(address)
}

/// Text at `0x605ea0` (180 bytes) passed to `core::panicking::panic`.
pub const WRITE_ASSERTION: &str = "assertion failed: !write_trades && !write_fills && !write_raw_book_diffs &&\n            !write_order_statuses && !write_misc_events &&\n    write_user_clearinghouse_states.is_none()";

/// The whole block, panicking where #115 panics. Returns the wallet
/// address and the loaded config.
pub fn validator_startup(chain: ChainName, flags: WriteFlags, cham_dir: &str) -> ([u8; 20], ValidatorConfig) {
    let config = load_node_config(&node_config_path(cham_dir)).expect("failed to load node config");
    let address: Result<[u8; 20], InvalidKey> = secret_key_to_address(&config.key.0);
    let address = address.expect("invalid validator wallet key");
    if assertion_applies(chain, &address) && !flags.assertion_holds() {
        panic!("{WRITE_ASSERTION}");
    }
    (address, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(text: &str) -> Result<ValidatorConfig, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    const KEY: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn key_is_required_and_sentry_ips_default_to_empty() {
        let config = decode(&format!(r#"{{"key":"{KEY}"}}"#)).unwrap();
        assert_eq!(config.key.0[31], 1);
        assert!(config.sentry_ips.0.is_empty());
        let missing = decode(r#"{"sentry_ips":["1.2.3.4"]}"#).unwrap_err();
        assert!(missing.starts_with("missing field `key`"), "{missing}");
        // Unknown names are skipped.
        assert!(decode(&format!(r#"{{"other":[1,{{}}],"key":"{KEY}"}}"#)).is_ok());
    }

    #[test]
    fn duplicates_and_a_third_sentry_are_rejected() {
        let dup = decode(&format!(r#"{{"key":"{KEY}","key":"{KEY}"}}"#)).unwrap_err();
        assert!(dup.starts_with("duplicate field `key`"), "{dup}");
        let dup = decode(&format!(r#"{{"sentry_ips":[],"key":"{KEY}","sentry_ips":[]}}"#)).unwrap_err();
        assert!(dup.starts_with("duplicate field `sentry_ips`"), "{dup}");
        let two = decode(&format!(r#"{{"key":"{KEY}","sentry_ips":["10.0.0.1","10.0.0.2"]}}"#)).unwrap();
        assert_eq!(two.sentry_ips.0, [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]);
        let three = decode(&format!(r#"{{"key":"{KEY}","sentry_ips":["1.1.1.1","1.1.1.2","1.1.1.3"]}}"#)).unwrap_err();
        assert!(three.starts_with("SentryIps can only have at most 2 IPs"), "{three}");
        // The sequence form has the same limit and default (both paths of 0x52633c0).
        assert!(decode(&format!(r#"["{KEY}"]"#)).unwrap().sentry_ips.0.is_empty());
        assert!(decode(&format!(r#"["{KEY}",["1.1.1.1","1.1.1.2","1.1.1.3"]]"#)).is_err());
        assert!(decode("[]").unwrap_err().starts_with("invalid length 0, expected struct ValidatorConfig with 2 elements"));
    }

    #[test]
    fn the_key_follows_the_fixed_hash_visitor() {
        let hex = &KEY[2..];
        // One lowercase 0x is optional; 0X is not a prefix.
        assert!(decode(&format!(r#"{{"key":"{hex}"}}"#)).is_ok());
        assert!(decode(&format!(r#"{{"key":"0X{hex}"}}"#)).is_err());
        assert!(decode(&format!(r#"{{"key":"0x0x{}"}}"#, &hex[2..])).is_err());
        // Exactly 64 bytes after the prefix.
        assert!(decode(&format!(r#"{{"key":"0x{}"}}"#, &hex[1..])).is_err());
        assert!(decode(&format!(r#"{{"key":"0x0{hex}"}}"#)).is_err());
        let err = decode(&format!(r#"{{"key":"0x{}g"}}"#, &hex[1..])).unwrap_err();
        assert!(err.contains("invalid hex character: g, at 65"), "{err}");
        // Whitespace counts toward the length but writes no byte.
        let spaced = decode(&format!(r#"{{"key":"0x  {}"}}"#, &hex[2..])).unwrap();
        assert_eq!(spaced.key.0[30..], [1, 0]);
        // serde_json's deserialize_str (0x525f7d0) takes only a string.
        let seq: Vec<String> = (1..=32).map(|b| b.to_string()).collect();
        assert!(decode(&format!(r#"{{"key":[{}]}}"#, seq.join(","))).is_err());
    }

    /// The 64 inputs of the decision `0x2aeba5f` (pass `0x2aebaae`, panic
    /// `0x2aee5d9`) from records.json of RE-012-i3927-poller-mode-partition:
    /// 63 panics, the only pass is all bytes 0 and the Option None.
    #[test]
    fn the_assertion_table_has_one_passing_case() {
        let mut passes = 0;
        for bits in 0u8..64 {
            let flags = WriteFlags {
                write_trades: bits & 1 != 0,
                write_fills: bits & 2 != 0,
                write_raw_book_diffs: bits & 4 != 0,
                write_order_statuses: bits & 8 != 0,
                write_misc_events: bits & 16 != 0,
                user_clearinghouse_states: bits & 32 != 0,
            };
            assert_eq!(flags.assertion_holds(), bits == 0);
            passes += usize::from(flags.assertion_holds());
        }
        assert_eq!(passes, 1);
    }

    #[test]
    fn only_mainnet_outside_the_five_keys_is_checked() {
        // First key of initializer 0x46e8b90 (RE-015-node115-chain-set-selectors).
        let text = "5795ab6e71ecbefa255fc4728cc34893ba992d44";
        let mut first = [0u8; 20];
        for (i, byte) in first.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        assert_eq!(GATED_TAG3_ADDRESSES[0], first);
        assert_eq!(GATED_TAG3_ADDRESSES.len(), 5);
        for address in GATED_TAG3_ADDRESSES {
            assert!(!assertion_applies(ChainName::Mainnet, &address));
        }
        let outside = [0x11u8; 20];
        assert!(assertion_applies(ChainName::Mainnet, &outside));
        for chain in [ChainName::Local, ChainName::Sandbox, ChainName::Testnet] {
            assert!(!assertion_applies(chain, &outside));
            for address in GATED_TAG3_ADDRESSES {
                assert!(!assertion_applies(chain, &address));
            }
        }
    }

    #[test]
    fn the_assertion_text_is_the_target_literal() {
        assert_eq!(WRITE_ASSERTION.len(), 0xb4);
    }
}
