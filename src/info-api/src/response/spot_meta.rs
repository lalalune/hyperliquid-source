//! Node #115 `spotMeta` response (selector arm 5, `0x2ef5c90` -> `0x2f190f0`, drop `0x2f02c50`),
//! including optional `debugDetails` (`0x2f19990` -> `0x2ebafd0` -> `0x2f18e80`).
use std::io::{self, Write};

use super::{wire_amount, WireDateTime};

// Emit UTF-8 runs verbatim and escape JSON string delimiters and controls.
fn string(out: &mut impl Write, value: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    let bytes = value.as_bytes();
    let mut start = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        let escaped: &[u8] = match byte {
            b'"' => br#"\""#,
            b'\\' => br"\\",
            8 => br"\b",
            9 => br"\t",
            10 => br"\n",
            12 => br"\f",
            13 => br"\r",
            0..=31 => b"",
            _ => continue,
        };
        out.write_all(&bytes[start..i])?;
        if escaped.is_empty() {
            write!(out, "\\u{byte:04x}")?;
        } else {
            out.write_all(escaped)?;
        }
        start = i + 1;
    }
    out.write_all(&bytes[start..])?;
    out.write_all(b"\"")
}

fn array<W: Write, T>(
    out: &mut W,
    items: impl IntoIterator<Item = T>,
    mut item: impl FnMut(&mut W, T) -> io::Result<()>,
) -> io::Result<()> {
    out.write_all(b"[")?;
    for (i, value) in items.into_iter().enumerate() {
        if i != 0 {
            out.write_all(b",")?;
        }
        item(out, value)?;
    }
    out.write_all(b"]")
}

/// A spot market, with token indices in base, quote order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotMarket<'a> {
    pub tokens: [u64; 2],
    pub name: &'a str,
    pub index: u64,
    pub is_canonical: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmContract {
    pub address: [u8; 20],
    pub extra_wei_decimals: i8,
}

/// Optional debug metadata emitted under `"debugDetails"` (`#115` `0x2f18e80`:
/// `deployer` `Option<[u8; 20]>` via `0x2ebbc50`, `deployTime` `NaiveDateTime` via
/// `0x2ebacb0` -> `0x2eabf70` -> `0x2f06ec0`). Omitted when `None` (niche byte `2` at `+0x74`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotTokenDebugDetails {
    pub deployer: Option<[u8; 20]>,
    pub deploy_time: WireDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpotToken<'a> {
    pub name: &'a str,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub index: u64,
    pub token_id: [u8; 16],
    pub is_canonical: bool,
    pub evm_contract: Option<EvmContract>,
    pub full_name: Option<&'a str>,
    pub deployer_trading_fee_share: f64,
    pub deployer_label: Option<&'a str>,
    pub debug_details: Option<SpotTokenDebugDetails>,
}

#[derive(Default)]
pub struct SpotMetadata<'a> {
    pub universe: &'a [SpotMarket<'a>],
    pub tokens: &'a [SpotToken<'a>],
}

/// Owned form of [`SpotMarket`] for `InfoStateSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotMarketSnapshot {
    pub tokens: [u64; 2],
    pub name: String,
    pub index: u64,
    pub is_canonical: bool,
}

/// Owned form of [`SpotToken`] for `InfoStateSnapshot`.
#[derive(Clone, Debug, PartialEq)]
pub struct SpotTokenSnapshot {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub index: u64,
    pub token_id: [u8; 16],
    pub is_canonical: bool,
    pub evm_contract: Option<EvmContract>,
    pub full_name: Option<String>,
    pub deployer_trading_fee_share: f64,
    pub deployer_label: Option<String>,
    pub debug_details: Option<SpotTokenDebugDetails>,
}

/// Owned `spotMeta` snapshot backing `InfoRequestKind::SpotMeta` with `includeDebugDetails` toggle.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpotMetaSnapshot {
    pub universe: Vec<SpotMarketSnapshot>,
    pub tokens: Vec<SpotTokenSnapshot>,
}

impl SpotMetaSnapshot {
    /// Serialize the `spotMeta` reply through [`SpotMetadata::write_json`].
    /// When `include_debug_details` is `false`, `debugDetails` is omitted on every token.
    pub fn to_json(&self, include_debug_details: bool) -> String {
        let universe: Vec<SpotMarket<'_>> = self
            .universe
            .iter()
            .map(|m| SpotMarket {
                tokens: m.tokens,
                name: &m.name,
                index: m.index,
                is_canonical: m.is_canonical,
            })
            .collect();
        let tokens: Vec<SpotToken<'_>> = self
            .tokens
            .iter()
            .map(|t| SpotToken {
                name: &t.name,
                sz_decimals: t.sz_decimals,
                wei_decimals: t.wei_decimals,
                index: t.index,
                token_id: t.token_id,
                is_canonical: t.is_canonical,
                evm_contract: t.evm_contract,
                full_name: t.full_name.as_deref(),
                deployer_trading_fee_share: t.deployer_trading_fee_share,
                deployer_label: t.deployer_label.as_deref(),
                debug_details: if include_debug_details {
                    t.debug_details
                } else {
                    None
                },
            })
            .collect();
        let meta = SpotMetadata {
            universe: &universe,
            tokens: &tokens,
        };
        let mut out = Vec::new();
        meta.write_json(&mut out)
            .expect("writing to a Vec cannot fail");
        String::from_utf8(out).expect("spotMeta JSON is UTF-8")
    }
}

impl SpotMetadata<'_> {
    /// Write the response in wire field order, preserving both supplied array orders.
    pub fn write_json(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(br#"{"universe":"#)?;
        array(out, self.universe, |out, market| {
            let [base, quote] = market.tokens;
            write!(out, r#"{{"tokens":[{base},{quote}],"name":"#)?;
            string(out, market.name)?;
            write!(
                out,
                r#","index":{},"isCanonical":{}}}"#,
                market.index, market.is_canonical
            )
        })?;
        out.write_all(br#","tokens":"#)?;
        array(out, self.tokens, write_token)?;
        out.write_all(b"}")
    }
}

fn write_hex(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    out.write_all(br#""0x"#)?;
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    out.write_all(b"\"")
}

fn write_token(out: &mut impl Write, token: &SpotToken<'_>) -> io::Result<()> {
    out.write_all(br#"{"name":"#)?;
    string(out, token.name)?;
    write!(
        out,
        r#","szDecimals":{},"weiDecimals":{},"index":{},"tokenId":"#,
        token.sz_decimals, token.wei_decimals, token.index
    )?;
    write_hex(out, &token.token_id)?;
    write!(
        out,
        r#","isCanonical":{},"evmContract":"#,
        token.is_canonical
    )?;
    if let Some(contract) = &token.evm_contract {
        out.write_all(br#"{"address":"#)?;
        write_hex(out, &contract.address)?;
        write!(
            out,
            r#","evm_extra_wei_decimals":{}}}"#,
            contract.extra_wei_decimals
        )?;
    } else {
        out.write_all(b"null")?;
    }
    out.write_all(br#","fullName":"#)?;
    if let Some(name) = token.full_name {
        string(out, name)?;
    } else {
        out.write_all(b"null")?;
    }
    out.write_all(br#","deployerTradingFeeShare":"#)?;
    string(out, &wire_amount(token.deployer_trading_fee_share))?;
    if let Some(label) = token.deployer_label {
        out.write_all(br#","deployerLabel":"#)?;
        string(out, label)?;
    }
    if let Some(debug) = &token.debug_details {
        out.write_all(br#","debugDetails":{"deployer":"#)?;
        if let Some(deployer) = &debug.deployer {
            write_hex(out, deployer)?;
        } else {
            out.write_all(b"null")?;
        }
        out.write_all(br#","deployTime":""#)?;
        debug.deploy_time.write_iso(out)?;
        out.write_all(br#""}"#)?;
    }
    out.write_all(b"}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_supplied_markets_and_tokens_with_native_wire_types() {
        let markets = [SpotMarket {
            tokens: [8, 3],
            name: "基\"\\",
            index: 12,
            is_canonical: false,
        }];
        let tokens = [
            SpotToken {
                name: "Q",
                sz_decimals: 6,
                wei_decimals: 8,
                index: 3,
                token_id: [0x00; 16],
                is_canonical: true,
                evm_contract: None,
                full_name: None,
                deployer_trading_fee_share: -0.0,
                deployer_label: None,
                debug_details: None,
            },
            SpotToken {
                name: "B",
                sz_decimals: 4,
                wei_decimals: 7,
                index: 8,
                token_id: [0xab; 16],
                is_canonical: false,
                evm_contract: Some(EvmContract {
                    address: [0xef; 20],
                    extra_wei_decimals: -3,
                }),
                full_name: Some("Base\nToken"),
                deployer_trading_fee_share: 0.125,
                deployer_label: Some(""),
                debug_details: None,
            },
        ];
        let metadata = SpotMetadata {
            universe: &markets,
            tokens: &tokens,
        };
        let mut bytes = Vec::new();
        metadata.write_json(&mut bytes).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            concat!(
                r#"{"universe":[{"tokens":[8,3],"name":"基\"\\","index":12,"isCanonical":false}],"tokens":["#,
                r#"{"name":"Q","szDecimals":6,"weiDecimals":8,"index":3,"tokenId":"0x00000000000000000000000000000000","#,
                r#""isCanonical":true,"evmContract":null,"fullName":null,"deployerTradingFeeShare":"0.0"},"#,
                r#"{"name":"B","szDecimals":4,"weiDecimals":7,"index":8,"tokenId":"0xabababababababababababababababab","#,
                r#""isCanonical":false,"evmContract":{"address":"0xefefefefefefefefefefefefefefefefefefefef","#,
                r#""evm_extra_wei_decimals":-3},"fullName":"Base\nToken","deployerTradingFeeShare":"0.125","deployerLabel":""}]}"#,
            )
        );
    }
}
