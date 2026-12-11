//! Node #115 public spot metadata response for the request without debug details.
use std::io::{self, Write};

use super::wire_amount;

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
pub struct SpotMarket<'a> {
    pub tokens: [u64; 2],
    pub name: &'a str,
    pub index: u64,
    pub is_canonical: bool,
}

pub struct EvmContract {
    pub address: [u8; 20],
    pub extra_wei_decimals: i8,
}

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
}

#[derive(Default)]
pub struct SpotMetadata<'a> {
    pub universe: &'a [SpotMarket<'a>],
    pub tokens: &'a [SpotToken<'a>],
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
