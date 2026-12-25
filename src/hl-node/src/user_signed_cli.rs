//! `delegate`, `staking-deposit` and `staking-withdrawal` (command cases
//! `0x2ae4731`, `0x2ae54b2`, `0x2ae5b13`) up to the point where the target
//! would send. Nothing here opens a connection.
//!
//! Observed in #115 (research/work-items/RE-012-i3929-user-signed-cli-commands):
//! each case loads the wallet (slot `0x64e73d8`, `0x564a410`), then calls a
//! builder with the chain byte (executor `+0x1e8`), its arguments and the
//! wallet: `0x5a70d60` (delegate, TokenDelegate tag `0xa8`), `0x5a70c20`
//! (staking-deposit, CDeposit `0xc4`), `0x5a70cc0` (staking-withdrawal,
//! CWithdraw `0xc3`). The builder takes one nonce from `0x15064f0`, writes it
//! both as the request's `Some(nonce)` and as the action's `nonce` field,
//! sets `signatureChainId` to the U256 1, `vault_address: None`, and passes
//! the record to the request builder `0x38d9c60`. These variants are exempt
//! (`0x36c3000` is false), so `expires_after` stays `None`, and `0x36c5350`
//! sends them to their own arms (`0x43d65a0`, `0x44fd230`, `0x44fe3f0`).
//! Each arm checks chain, vault, nonce and expiry, hashes the EIP-712 typed
//! data (`0x46e2b20` -> `0x4434a00`, `0x46e3ae0` -> `0x442e980`,
//! `0x46e41a0` -> `0x4435b50`) and signs it with the wallet (`0x1588750`).

use action_wire::eip712::ChainSelector;
use action_wire::user::{UserAction, UserSignedAction};
use action_wire::variants::ACTION_VARIANTS;
use action_wire::Address;

use crate::send_signed::{SignedRequest, next_nonce, sign_hash};

/// `movq $0x1, 0x20(%rsp)` with zero upper words in all three builders:
/// `signatureChainId` is the U256 1 (native little-endian limbs).
pub const SIGNATURE_CHAIN_ID_LE: [u8; 32] = {
    let mut id = [0u8; 32];
    id[0] = 1;
    id
};

/// The arguments the three cases pass to their builders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakingCommand {
    /// Executor `+0xd0` (20 bytes), `+0xc8`, `+0xe4`.
    Delegate { validator: Address, wei: u64, undelegate: bool },
    /// Executor `+0xc8`.
    Deposit { wei: u64 },
    /// Executor `+0xc8`.
    Withdrawal { wei: u64 },
}

impl StakingCommand {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Delegate { .. } => "delegate",
            Self::Deposit { .. } => "staking-deposit",
            Self::Withdrawal { .. } => "staking-withdrawal",
        }
    }

    /// The action the builder writes, with the one nonce it took.
    pub fn action(&self, nonce: u64) -> UserAction<'static> {
        match *self {
            Self::Delegate { validator, wei, undelegate } => {
                UserAction::TokenDelegate { validator, wei, is_undelegate: undelegate, nonce }
            }
            Self::Deposit { wei } => UserAction::CDeposit { wei, nonce },
            Self::Withdrawal { wei } => UserAction::CWithdraw { wei, nonce },
        }
    }
}

/// The builder and the user-signed arm. The arm's four checks always pass
/// here: the builder copies the chain byte and the nonce into the action and
/// leaves vault and expiry empty, so the arm never falls back to the L1 pad.
pub fn build_request(
    secret: &[u8; 32],
    chain: ChainSelector,
    command: StakingCommand,
    nonce: u64,
) -> SignedRequest {
    let action = command.action(nonce);
    let signed = UserSignedAction { signature_chain_id_le: SIGNATURE_CHAIN_ID_LE, chain, action };
    let signature = sign_hash(secret, &signed.signing_digest(None));
    SignedRequest {
        index: action.variant().index,
        nonce,
        vault_address: None,
        expires_after: None,
        signature,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The line `hl-node` prints on standard error where the target would send.
pub fn stop_line(command: StakingCommand, request: &SignedRequest, signer: Address) -> String {
    format!(
        "hl-node: {} {} signer=0x{} nonce={} r=0x{} s=0x{} v={}; not sent: networking is disabled offline",
        command.name(),
        ACTION_VARIANTS[request.index].wire_name,
        hex(&signer),
        request.nonce,
        hex(&request.signature.r),
        hex(&request.signature.s),
        request.signature.v,
    )
}

/// Read the parsed arguments. The parser has already validated each value
/// (`0x56544b0` for wei, `0x5654942` for the validator address).
pub fn from_values(
    subcommand: crate::cli::Subcommand,
    values: &std::collections::BTreeMap<String, String>,
    flags: &std::collections::BTreeSet<String>,
) -> Option<StakingCommand> {
    use crate::cli::Subcommand;
    let wei = values.get("wei")?.parse().ok()?;
    Some(match subcommand {
        Subcommand::Delegate => StakingCommand::Delegate {
            validator: node115_base::address_text::parse_address20(values.get("validator")?).ok()?,
            wei,
            undelegate: flags.contains("undelegate"),
        },
        Subcommand::StakingDeposit => StakingCommand::Deposit { wei },
        Subcommand::StakingWithdrawal => StakingCommand::Withdrawal { wei },
        _ => return None,
    })
}

/// The case, in the target's order: wallet, nonce, signature.
pub fn run(key: Option<&str>, command: StakingCommand, chain: ChainSelector) -> String {
    let (secret, signer) = crate::wallet::load_signing_key(key);
    let request = build_request(&secret, chain, command, next_nonce());
    stop_line(command, &request, signer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::eip712::{self, Eip712FieldValue as Word};
    use action_wire::ActionContext;
    use node115_consensus::verification_primitives;

    fn test_key(label: &str) -> [u8; 32] {
        action_wire::keccak256(label.as_bytes())
    }

    const CHAINS: [ChainSelector; 4] =
        [ChainSelector::Local, ChainSelector::Sandbox, ChainSelector::Testnet, ChainSelector::Mainnet];

    fn commands() -> [StakingCommand; 4] {
        [
            StakingCommand::Delegate { validator: [0x5a; 20], wei: 100_000_000, undelegate: false },
            StakingCommand::Delegate { validator: [0x5a; 20], wei: 100_000_000, undelegate: true },
            StakingCommand::Deposit { wei: 1 },
            StakingCommand::Withdrawal { wei: u64::MAX },
        ]
    }

    /// The tags the builders write (`movq $0xa8/$0xc4/$0xc3, 0x18(%rsp)`).
    #[test]
    fn builders_write_the_target_variant_tags() {
        let tags: Vec<u64> = commands()
            .iter()
            .map(|c| ACTION_VARIANTS[c.action(7).variant().index].canonical_tag)
            .collect();
        assert_eq!(tags, [0xa8, 0xa8, 0xc4, 0xc3]);
    }

    /// The digest, written out from the EIP-712 type strings of the three
    /// standalone wrappers, the chain label and domain chain ID 1.
    #[test]
    fn digests_follow_the_typed_data_of_the_wrappers() {
        let mut id = [0u8; 32];
        id[31] = 1;
        for chain in CHAINS {
            for command in commands() {
                let nonce = 1_700_000_000_123;
                let label = Word::String(chain.label());
                let (ty, words) = match command {
                    StakingCommand::Delegate { validator, wei, undelegate } => (
                        "HyperliquidTransaction:TokenDelegate(string hyperliquidChain,address validator,uint64 wei,bool isUndelegate,uint64 nonce)",
                        vec![label, Word::Address(validator), Word::Uint64(wei), Word::Bool(undelegate), Word::Uint64(nonce)],
                    ),
                    StakingCommand::Deposit { wei } => (
                        "HyperliquidTransaction:CDeposit(string hyperliquidChain,uint64 wei,uint64 nonce)",
                        vec![label, Word::Uint64(wei), Word::Uint64(nonce)],
                    ),
                    StakingCommand::Withdrawal { wei } => (
                        "HyperliquidTransaction:CWithdraw(string hyperliquidChain,uint64 wei,uint64 nonce)",
                        vec![label, Word::Uint64(wei), Word::Uint64(nonce)],
                    ),
                };
                let expected = eip712::signing_digest(id, ty, &words);
                let signed = UserSignedAction {
                    signature_chain_id_le: SIGNATURE_CHAIN_ID_LE,
                    chain,
                    action: command.action(nonce),
                };
                assert_eq!(signed.signing_digest(None), expected, "{command:?} {chain:?}");
                // Control: another domain chain ID gives another digest.
                let mut other = id;
                other[31] = 2;
                assert_ne!(eip712::signing_digest(other, ty, &words), expected);
            }
        }
    }

    #[test]
    fn requests_recover_to_the_wallet_and_pass_the_arm_checks() {
        let curve = &verification_primitives().curve;
        for (n, label) in ["one", "two"].iter().enumerate() {
            let secret = test_key(label);
            let signer = crate::wallet::secret_key_to_address(&secret).unwrap();
            for chain in CHAINS {
                for command in commands() {
                    let nonce = 1_700_000_000_000 + n as u64;
                    let request = build_request(&secret, chain, command, nonce);
                    assert_eq!((request.nonce, request.vault_address, request.expires_after), (nonce, None, None));
                    assert!(matches!(request.signature.v, 27 | 28));
                    let record = request.signature.node_record();
                    let context = ActionContext { chain, nonce, vault_address: None, expires_after: None };
                    let signed = UserSignedAction {
                        signature_chain_id_le: SIGNATURE_CHAIN_ID_LE,
                        chain,
                        action: command.action(nonce),
                    };
                    assert_eq!(signed.recover_signer(&context, curve, &record, None), Ok(signer));
                    // Controls: each arm check rejects, and another field signs another signer.
                    let bad = ActionContext { nonce: nonce + 1, ..context };
                    assert!(signed.recover_signer(&bad, curve, &record, None).is_err());
                    let bad = ActionContext { expires_after: Some(1), ..context };
                    assert!(signed.recover_signer(&bad, curve, &record, None).is_err());
                    let bad = ActionContext { vault_address: Some([1; 20]), ..context };
                    assert!(signed.recover_signer(&bad, curve, &record, None).is_err());
                    let flipped = if chain == ChainSelector::Mainnet { ChainSelector::Testnet } else { ChainSelector::Mainnet };
                    let other = UserSignedAction { chain: flipped, ..signed };
                    let ctx = ActionContext { chain: flipped, ..context };
                    assert_ne!(other.recover_signer(&ctx, curve, &record, None), Ok(signer));
                    let other = UserSignedAction { signature_chain_id_le: [0; 32], ..signed };
                    assert_ne!(other.recover_signer(&context, curve, &record, None), Ok(signer));
                }
            }
        }
    }

    #[test]
    fn deposit_and_withdrawal_sign_different_messages() {
        let secret = test_key("pair");
        let a = build_request(&secret, ChainSelector::Mainnet, StakingCommand::Deposit { wei: 5 }, 9);
        let b = build_request(&secret, ChainSelector::Mainnet, StakingCommand::Withdrawal { wei: 5 }, 9);
        assert_ne!(a.signature, b.signature);
        assert_eq!(a, build_request(&secret, ChainSelector::Mainnet, StakingCommand::Deposit { wei: 5 }, 9));
    }

    #[test]
    fn arguments_come_from_the_parsed_values() {
        use crate::cli::Subcommand;
        let mut values = std::collections::BTreeMap::new();
        let mut flags = std::collections::BTreeSet::new();
        values.insert("wei".to_string(), "42".to_string());
        assert_eq!(from_values(Subcommand::StakingDeposit, &values, &flags), Some(StakingCommand::Deposit { wei: 42 }));
        assert_eq!(from_values(Subcommand::StakingWithdrawal, &values, &flags), Some(StakingCommand::Withdrawal { wei: 42 }));
        assert_eq!(from_values(Subcommand::Delegate, &values, &flags), None);
        values.insert("validator".to_string(), format!("0x{}", "ab".repeat(20)));
        flags.insert("undelegate".to_string());
        assert_eq!(
            from_values(Subcommand::Delegate, &values, &flags),
            Some(StakingCommand::Delegate { validator: [0xab; 20], wei: 42, undelegate: true })
        );
        assert_eq!(from_values(Subcommand::PrintAddress, &values, &flags), None);
    }
}
