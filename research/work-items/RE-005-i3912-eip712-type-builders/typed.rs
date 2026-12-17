// RE-005 / #3912: clean-room reconstruction of the 40 node #115 EIP-712 type-hash builders
// for user-signed actions ("HyperliquidTransaction:<Name>" primary types). Field names go
// through the private underscore-to-camelCase helper (node 0x41c5490, already registered).
// Field types were read from the ParamType words each target body stores. MIT licensed.
use ethers_core::abi::ParamType;
use ethers_core::types::transaction::eip712::{make_type_hash, Eip712Error};
#[global_allocator]
pub static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
const PREFIX: &str = "HyperliquidTransaction:";

#[inline(never)]
fn key(raw: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for ch in raw.chars() {
        if ch == '_' {
            upper = true;
        } else if upper {
            out.push(ch.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// #115 0x43cea10 (908 B): CWithdraw type hash.
#[inline(never)]
pub fn th_43cea10() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}CWithdraw", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("wei"), ParamType::Uint(64)),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43cf850 (1548 B): SendAsset type hash.
#[inline(never)]
pub fn th_43cf850() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}SendAsset", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("destination"), ParamType::String),
            (key("source_dex"), ParamType::String),
            (key("destination_dex"), ParamType::String),
            (key("token"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("from_sub_account"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d0740 (1148 B): GovPropose type hash.
#[inline(never)]
pub fn th_43d0740() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}GovPropose", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("title"), ParamType::String),
            (key("description"), ParamType::String),
            (key("category"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d1c50 (892 B): CUserModify type hash.
#[inline(never)]
pub fn th_43d1c50() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}CUserModify", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("extend_long_term_staking"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d2680 (780 B): GovVote type hash.
#[inline(never)]
pub fn th_43d2680() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}GovVote", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("id"), ParamType::FixedBytes(32)),
            (key("choice"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d3130 (764 B): UsdSend type hash.
#[inline(never)]
pub fn th_43d3130() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UsdSend", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("destination"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("time"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d3c70 (1020 B): ApproveAgent type hash.
#[inline(never)]
pub fn th_43d3c70() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}ApproveAgent", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("agent_address"), ParamType::Address),
            (key("agent_name"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d4a40 (1164 B): TokenDelegate type hash.
#[inline(never)]
pub fn th_43d4a40() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}TokenDelegate", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("validator"), ParamType::Address),
            (key("wei"), ParamType::Uint(64)),
            (key("is_undelegate"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d5840 (636 B): CDeposit type hash.
#[inline(never)]
pub fn th_43d5840() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}CDeposit", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("wei"), ParamType::Uint(64)),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d6220 (892 B): SpotSend type hash.
#[inline(never)]
pub fn th_43d6220() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}SpotSend", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("destination"), ParamType::String),
            (key("token"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("time"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d7170 (764 B): Withdraw type hash.
#[inline(never)]
pub fn th_43d7170() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}Withdraw", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("destination"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("time"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d8140 (636 B): CWithdraw type hash.
#[inline(never)]
pub fn th_43d8140() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}CWithdraw", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("wei"), ParamType::Uint(64)),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d8a10 (1020 B): LinkStakingUser type hash.
#[inline(never)]
pub fn th_43d8a10() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}LinkStakingUser", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("user"), ParamType::Address),
            (key("is_finalize"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43d98a0 (1292 B): SendAsset type hash.
#[inline(never)]
pub fn th_43d98a0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}SendAsset", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("destination"), ParamType::String),
            (key("source_dex"), ParamType::String),
            (key("destination_dex"), ParamType::String),
            (key("token"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("from_sub_account"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43da950 (1036 B): UsdClassTransfer type hash.
#[inline(never)]
pub fn th_43da950() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UsdClassTransfer", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("amount"), ParamType::String),
            (key("to_perp"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43db410 (1020 B): ApproveBuilderFee type hash.
#[inline(never)]
pub fn th_43db410() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}ApproveBuilderFee", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("max_fee_rate"), ParamType::String),
            (key("builder"), ParamType::Address),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x43dbfa0 (892 B): GovPropose type hash.
#[inline(never)]
pub fn th_43dbfa0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}GovPropose", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("title"), ParamType::String),
            (key("description"), ParamType::String),
            (key("category"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x44274e0 (1020 B): UserDexAbstraction type hash.
#[inline(never)]
pub fn th_44274e0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UserDexAbstraction", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("user"), ParamType::Address),
            (key("enabled"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4427f40 (1020 B): UserSetAbstraction type hash.
#[inline(never)]
pub fn th_4427f40() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UserSetAbstraction", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("user"), ParamType::Address),
            (key("abstraction"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x44290c0 (1836 B): SendToEvmWithData type hash.
#[inline(never)]
pub fn th_44290c0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}SendToEvmWithData", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("token"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("source_dex"), ParamType::String),
            (key("destination_recipient"), ParamType::String),
            (key("address_encoding"), ParamType::String),
            (key("destination_chain_id"), ParamType::Uint(32)),
            (key("gas_limit"), ParamType::Uint(64)),
            (key("data"), ParamType::Bytes),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4429e40 (1020 B): UserPortfolioMargin type hash.
#[inline(never)]
pub fn th_4429e40() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UserPortfolioMargin", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("user"), ParamType::Address),
            (key("enabled"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x442a730 (636 B): CUserModify type hash.
#[inline(never)]
pub fn th_442a730() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}CUserModify", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("extend_long_term_staking"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x442b7a0 (764 B): ApproveAgent type hash.
#[inline(never)]
pub fn th_442b7a0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}ApproveAgent", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("agent_address"), ParamType::Address),
            (key("agent_name"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x442c0d0 (892 B): ConvertToMultiSigUser type hash.
#[inline(never)]
pub fn th_442c0d0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}ConvertToMultiSigUser", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("signers"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x442ca30 (908 B): TokenDelegate type hash.
#[inline(never)]
pub fn th_442ca30() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}TokenDelegate", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("validator"), ParamType::Address),
            (key("wei"), ParamType::Uint(64)),
            (key("is_undelegate"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x44372e0 (764 B): LinkStakingUser type hash.
#[inline(never)]
pub fn th_44372e0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}LinkStakingUser", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("user"), ParamType::Address),
            (key("is_finalize"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4437d50 (764 B): UsdClassTransfer type hash.
#[inline(never)]
pub fn th_4437d50() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UsdClassTransfer", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("amount"), ParamType::String),
            (key("to_perp"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4438640 (892 B): StakingLinkDisableTradingUser type hash.
#[inline(never)]
pub fn th_4438640() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}StakingLinkDisableTradingUser", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("trading_user"), ParamType::Address),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4438f80 (764 B): ApproveBuilderFee type hash.
#[inline(never)]
pub fn th_4438f80() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}ApproveBuilderFee", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("max_fee_rate"), ParamType::String),
            (key("builder"), ParamType::Address),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x443a170 (1564 B): SendToEvmWithData type hash.
#[inline(never)]
pub fn th_443a170() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}SendToEvmWithData", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("token"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("source_dex"), ParamType::String),
            (key("destination_recipient"), ParamType::String),
            (key("address_encoding"), ParamType::String),
            (key("destination_chain_id"), ParamType::Uint(32)),
            (key("gas_limit"), ParamType::Uint(64)),
            (key("data"), ParamType::Bytes),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x443ad00 (764 B): UserDexAbstraction type hash.
#[inline(never)]
pub fn th_443ad00() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UserDexAbstraction", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("user"), ParamType::Address),
            (key("enabled"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x443b560 (764 B): UserSetAbstraction type hash.
#[inline(never)]
pub fn th_443b560() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UserSetAbstraction", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("user"), ParamType::Address),
            (key("abstraction"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x443bec0 (764 B): UserPortfolioMargin type hash.
#[inline(never)]
pub fn th_443bec0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UserPortfolioMargin", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("user"), ParamType::Address),
            (key("enabled"), ParamType::Bool),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x443ccc0 (636 B): ConvertToMultiSigUser type hash.
#[inline(never)]
pub fn th_443ccc0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}ConvertToMultiSigUser", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("signers"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x443db40 (636 B): StakingLinkDisableTradingUser type hash.
#[inline(never)]
pub fn th_443db40() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}StakingLinkDisableTradingUser", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("trading_user"), ParamType::Address),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x45001d0 (1036 B): GovVote type hash.
#[inline(never)]
pub fn th_45001d0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}GovVote", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("id"), ParamType::FixedBytes(32)),
            (key("choice"), ParamType::String),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4500d70 (1020 B): UsdSend type hash.
#[inline(never)]
pub fn th_4500d70() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}UsdSend", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("destination"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("time"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4502020 (908 B): CDeposit type hash.
#[inline(never)]
pub fn th_4502020() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}CDeposit", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("wei"), ParamType::Uint(64)),
            (key("nonce"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x45030d0 (1148 B): SpotSend type hash.
#[inline(never)]
pub fn th_45030d0() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}SpotSend", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("destination"), ParamType::String),
            (key("token"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("time"), ParamType::Uint(64)),
        ],
    ))
}

/// #115 0x4503e70 (1020 B): Withdraw type hash.
#[inline(never)]
pub fn th_4503e70() -> Result<[u8; 32], Eip712Error> {
    Ok(make_type_hash(
        format!("{}Withdraw", PREFIX),
        &[
            ("hyperliquidChain".to_string(), ParamType::String),
            (key("payload_multi_sig_user"), ParamType::Address),
            (key("outer_signer"), ParamType::Address),
            (key("destination"), ParamType::String),
            (key("amount"), ParamType::String),
            (key("time"), ParamType::Uint(64)),
        ],
    ))
}

pub static ALL: &[(&str, fn() -> Result<[u8; 32], Eip712Error>)] = &[
    ("0x43cea10", th_43cea10),
    ("0x43cf850", th_43cf850),
    ("0x43d0740", th_43d0740),
    ("0x43d1c50", th_43d1c50),
    ("0x43d2680", th_43d2680),
    ("0x43d3130", th_43d3130),
    ("0x43d3c70", th_43d3c70),
    ("0x43d4a40", th_43d4a40),
    ("0x43d5840", th_43d5840),
    ("0x43d6220", th_43d6220),
    ("0x43d7170", th_43d7170),
    ("0x43d8140", th_43d8140),
    ("0x43d8a10", th_43d8a10),
    ("0x43d98a0", th_43d98a0),
    ("0x43da950", th_43da950),
    ("0x43db410", th_43db410),
    ("0x43dbfa0", th_43dbfa0),
    ("0x44274e0", th_44274e0),
    ("0x4427f40", th_4427f40),
    ("0x44290c0", th_44290c0),
    ("0x4429e40", th_4429e40),
    ("0x442a730", th_442a730),
    ("0x442b7a0", th_442b7a0),
    ("0x442c0d0", th_442c0d0),
    ("0x442ca30", th_442ca30),
    ("0x44372e0", th_44372e0),
    ("0x4437d50", th_4437d50),
    ("0x4438640", th_4438640),
    ("0x4438f80", th_4438f80),
    ("0x443a170", th_443a170),
    ("0x443ad00", th_443ad00),
    ("0x443b560", th_443b560),
    ("0x443bec0", th_443bec0),
    ("0x443ccc0", th_443ccc0),
    ("0x443db40", th_443db40),
    ("0x45001d0", th_45001d0),
    ("0x4500d70", th_4500d70),
    ("0x4502020", th_4502020),
    ("0x45030d0", th_45030d0),
    ("0x4503e70", th_4503e70),
];

