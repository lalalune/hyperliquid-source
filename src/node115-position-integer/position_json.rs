//! #115 0x2f06b30. Successful JSON response for resolved finite positions.
use account_response::Response;
use clearinghouse_json::amount;
use grouped::Grouped;
use std::io::{self, Write};

fn coin(out: &mut impl Write, name: &[u8]) -> io::Result<()> {
    std::str::from_utf8(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut start = 0;
    for (i, &byte) in name.iter().enumerate() {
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
        out.write_all(&name[start..i])?;
        if escaped.is_empty() {
            write!(out, "\\u{byte:04x}")?;
        } else {
            out.write_all(escaped)?;
        }
        start = i + 1;
    }
    out.write_all(&name[start..])
}

fn optional(out: &mut impl Write, value: Option<f64>) -> io::Result<()> {
    match value {
        Some(x) => amount(out, x),
        None => out.write_all(b"null"),
    }
}

pub fn position(out: &mut impl Write, row: &Grouped) -> io::Result<()> {
    let r = &row.response;
    let n = &r.numbers;
    let v = &n.values;
    out.write_all(b"{\"coin\":\"")?;
    coin(out, &r.asset.name)?;
    out.write_all(b"\",\"szi\":")?;
    amount(out, v[1])?;
    // 0x2f061bf reads one byte. The producer's arithmetic tests the full tag separately.
    let cross = n.tag as u8 == 0;
    let kind = if cross { "cross" } else { "isolated" };
    write!(
        out,
        ",\"leverage\":{{\"type\":\"{kind}\",\"value\":{}",
        n.divisor
    )?;
    if !cross {
        out.write_all(b",\"rawUsd\":")?;
        amount(out, v[0])?;
    }
    out.write_all(b"},\"entryPx\":")?;
    optional(out, n.entry_price)?;
    out.write_all(b",\"positionValue\":")?;
    amount(out, v[2])?;
    out.write_all(b",\"unrealizedPnl\":")?;
    amount(out, v[3])?;
    out.write_all(b",\"returnOnEquity\":")?;
    amount(out, v[4])?;
    out.write_all(b",\"liquidationPx\":")?;
    optional(out, row.candidate)?;
    out.write_all(b",\"marginUsed\":")?;
    amount(out, v[5])?;
    write!(
        out,
        ",\"maxLeverage\":{},\"cumFunding\":{{\"allTime\":",
        r.range
    )?;
    amount(out, v[6])?;
    out.write_all(b",\"sinceOpen\":")?;
    amount(out, v[7])?;
    out.write_all(b",\"sinceChange\":")?;
    amount(out, v[8])?;
    out.write_all(b"}}")
}

pub fn write_json<W: Write>(out: &mut W, response: &Response) -> io::Result<()> {
    clearinghouse_json::write_body(out, response, position)
}
