//! The L1 `Action` that node #115 builds from an admitted CoreWriter action, rendered as the JSON
//! that #115's own `Action` writer `0x36aef70` emits for it (compact form).
//!
//! Evidence: `research/work-items/RE-011-i3918-corewriter-action-json`. The parser `0x38bf120`
//! and the writer `0x36aef70` were interpreted together for every active action id; each arm
//! stores the `Action` tag word `0x86 + variant index` (`RE-010-action-serialize-tag-dispatch-115`)
//! and the common join `0x38c0055` copies `0xf0` bytes into the pushed element (`0x38c0267`).
//! Field names and key order are those of the #115 output, not chosen here.

use crate::system::{
    core_writer_action_values_admitted, decode_core_writer_action9, parse_core_writer_frame,
    split_core_writer_payload,
};
use core::fmt::Write as _;

/// Chain byte the parser reads from its context (`movzx r14d, byte [r14+0x58]` at `0x38bf44f`)
/// and stores into the user-signed actions; the writer prints these names for 0..=3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HyperliquidChain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

impl HyperliquidChain {
    #[must_use]
    pub const fn from_context_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Local,
            1 => Self::Sandbox,
            2 => Self::Testnet,
            3 => Self::Mainnet,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Sandbox => "Sandbox",
            Self::Testnet => "Testnet",
            Self::Mainnet => "Mainnet",
        }
    }
}

/// `(tag word, Rust variant, serde "type")` of the `Action` each active CoreWriter action id
/// builds. The tag word is the `mov eax, imm32` of the arm (for example `0x38bfab4` for action 2).
#[must_use]
pub const fn core_writer_action_variant(action_id: u32) -> Option<(u64, &'static str, &'static str)> {
    Some(match action_id {
        1 => (0x94, "Order", "order"),
        2 => (0xb2, "VaultTransfer", "vaultTransfer"),
        3 => (0xa8, "TokenDelegate", "tokenDelegate"),
        4 => (0xc4, "CDeposit", "cDeposit"),
        5 => (0xc3, "CWithdraw", "cWithdraw"),
        6 => (0xbf, "SystemSpotSend", "SystemSpotSendAction"),
        7 => (0xc1, "SystemUsdClassTransfer", "SystemUsdClassTransferAction"),
        8 => (0xc9, "FinalizeEvmContract", "finalizeEvmContract"),
        9 => (0x87, "ApproveAgent3", "approveAgent"),
        10 => (0x89, "Cancel", "cancel"),
        11 => (0x8a, "CancelByCloid", "cancelByCloid"),
        12 => (0xcc, "SystemApproveBuilderFee", "SystemApproveBuilderFeeAction"),
        13 => (0xcd, "SystemSendAsset", "SystemSendAssetAction"),
        15 => (0xbe, "SystemBole", "SystemBoleAction"),
        16 => (0xd3, "UserSetAbstraction", "userSetAbstraction"),
        17 => (0xd5, "UserOutcome", "userOutcome"),
        _ => return None,
    })
}

fn uint(word: &[u8]) -> u128 {
    word.iter().fold(0u128, |acc, &b| acc << 8 | u128::from(b))
}

fn address(word: &[u8]) -> String {
    let mut out = String::from("\"0x");
    for b in word {
        let _ = write!(out, "{b:02x}");
    }
    out.push('"');
    out
}

/// Price and size of action 1: the `u64` divided by 10^8, fraction without trailing zeros.
fn scaled_1e8(value: u128) -> String {
    let (int, frac) = (value / 100_000_000, value % 100_000_000);
    if frac == 0 {
        return int.to_string();
    }
    let digits = format!("{frac:08}");
    format!("{int}.{}", digits.trim_end_matches('0'))
}

/// Amount of action 17 (`0x38c0450`): the `u64` divided by 10^5, all five fraction digits kept
/// unless the fraction is zero.
fn scaled_1e5(value: u128) -> String {
    let (int, frac) = (value / 100_000, value % 100_000);
    if frac == 0 {
        int.to_string()
    } else {
        format!("{int}.{frac:05}")
    }
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn signed_head(chain: HyperliquidChain) -> String {
    format!("\"signatureChainId\":\"0x0\",\"hyperliquidChain\":\"{}\"", chain.name())
}

/// Compact JSON of the `Action` #115 pushes for the CoreWriter `raw` bytes, or `None` when the
/// parser refuses them (frame, payload or value rules of [`crate::system`]). No disabled set.
#[must_use]
pub fn core_writer_action_json(raw: &[u8], chain: HyperliquidChain) -> Option<String> {
    let frame = parse_core_writer_frame(raw, |_, _| false).ok()?;
    let (_, _, kind) = core_writer_action_variant(frame.action_id)?;
    if frame.action_id == 9 {
        let a = decode_core_writer_action9(frame.payload).ok()?;
        let name = if a.string.is_empty() { "null".to_string() } else { json_string(a.string) };
        return Some(format!(
            "{{\"type\":\"{kind}\",{},\"agentAddress\":{},\"agentName\":{name},\"nonce\":0}}",
            signed_head(chain),
            address(&a.address)
        ));
    }
    let words = split_core_writer_payload(frame.action_id, frame.payload)?.ok()?;
    if !core_writer_action_values_admitted(frame.action_id, &words) {
        return None;
    }
    let u = |i: usize| uint(words[i]);
    let b = |i: usize| u(i) != 0;
    let a = |i: usize| address(words[i]);
    let body = match frame.action_id {
        1 => {
            let tif = ["Alo", "Gtc", "Ioc"][(u(5) - 1) as usize];
            let cloid = if u(6) == 0 { String::new() } else { format!(",\"c\":\"0x{:032x}\"", u(6)) };
            format!(
                "\"orders\":[{{\"a\":{},\"b\":{},\"p\":\"{}\",\"s\":\"{}\",\"r\":{},\"t\":{{\"limit\":{{\"tif\":\"{tif}\"}}}}{cloid}}}],\"grouping\":\"na\"",
                u(0), b(1), scaled_1e8(u(2)), scaled_1e8(u(3)), b(4)
            )
        }
        2 => format!("\"vaultAddress\":{},\"isDeposit\":{},\"usd\":{}", a(0), b(1), u(2)),
        3 => format!(
            "{},\"validator\":{},\"wei\":{},\"isUndelegate\":{},\"nonce\":0",
            signed_head(chain), a(0), u(1), b(2)
        ),
        4 | 5 => format!("{},\"wei\":{},\"nonce\":0", signed_head(chain), u(0)),
        6 => format!("\"destination\":{},\"token\":{},\"wei\":{}", a(0), u(1), u(2)),
        7 => format!("\"ntl\":{},\"toPerp\":{}", u(0), b(1)),
        8 => {
            let input = match u(1) {
                1 => format!("{{\"create\":{{\"nonce\":{}}}}}", u(2)),
                2 => "\"firstStorageSlot\"".to_string(),
                _ => "\"customStorageSlot\"".to_string(),
            };
            format!("\"token\":{},\"input\":{input}", u(0))
        }
        10 => format!("\"cancels\":[{{\"a\":{},\"o\":{}}}]", u(0), u(1)),
        11 => format!("\"cancels\":[{{\"asset\":{},\"cloid\":\"0x{:032x}\"}}]", u(0), u(1)),
        12 => format!("\"maxFeeRate\":{},\"builder\":{}", u(0), a(1)),
        13 => {
            let dex = |i: usize| if u(i) == u128::from(u32::MAX) { "null".to_string() } else { u(i).to_string() };
            // `fromSubAccount` is an `Option<Address>`: the zero address (a send from the main
            // account, not a sub-account) is its `None`, like the `u32::MAX` dex sentinel above.
            let from_sub_account =
                if words[1].iter().all(|&byte| byte == 0) { "null".to_string() } else { a(1) };
            format!(
                "\"destination\":{},\"fromSubAccount\":{},\"sourceDexOrSpot\":{},\"destinationDexOrSpot\":{},\"token\":{},\"wei\":{}",
                a(0), from_sub_account, dex(2), dex(3), u(4), u(5)
            )
        }
        15 => {
            let op = ["supply", "withdraw", "borrow", "repay"][u(0) as usize];
            let wei = if u(2) == 0 { "null".to_string() } else { u(2).to_string() };
            format!("\"operation\":\"{op}\",\"token\":{},\"wei\":{wei}", u(1))
        }
        16 => {
            let abstraction = ["i", "u", "p"][(u(1) - 1) as usize];
            format!(
                "{},\"user\":{},\"abstraction\":\"{abstraction}\",\"nonce\":0",
                signed_head(chain), a(0)
            )
        }
        17 => {
            let amount = if u(3) == 0 { "null".to_string() } else { format!("\"{}\"", scaled_1e5(u(3))) };
            let (first, second) = (u(1), u(2));
            match u(0) {
                0 => format!("\"splitOutcome\":{{\"outcome\":{second},\"amount\":{amount}}}"),
                1 => format!("\"mergeOutcome\":{{\"outcome\":{second},\"amount\":{amount}}}"),
                2 => format!("\"mergeQuestion\":{{\"question\":{first},\"amount\":{amount}}}"),
                _ => format!("\"negateOutcome\":{{\"question\":{first},\"outcome\":{second},\"amount\":{amount}}}"),
            }
        }
        _ => return None,
    };
    Some(format!("{{\"type\":\"{kind}\",{body}}}"))
}
