//! #115 successful clearinghouseState body, 0x2f13fb0.
use account_response::Response;
use grouped::Grouped;
use std::io::{self, Write};

/// 0x2edf980 via 0x44a61d0. Input domain here is finite binary64.
pub fn amount(out: &mut impl Write, value: f64) -> io::Result<()> {
    let text = format!("{value:.10}");
    let trimmed = text.trim_end_matches('0');
    let unsigned_zero = if trimmed == "-0." { "0." } else { trimmed };
    write!(
        out,
        "\"{unsigned_zero}{}\"",
        if unsigned_zero.ends_with('.') {
            "0"
        } else {
            ""
        }
    )
}

fn summary(out: &mut impl Write, values: &[f64]) -> io::Result<()> {
    out.write_all(b"{\"accountValue\":")?;
    amount(out, values[0])?;
    out.write_all(b",\"totalNtlPos\":")?;
    amount(out, values[1])?;
    out.write_all(b",\"totalRawUsd\":")?;
    amount(out, values[2])?;
    out.write_all(b",\"totalMarginUsed\":")?;
    amount(out, values[3])?;
    out.write_all(b"}")
}

/// The callback writes just the inner position object at 0x2f06b30.
/// As with other streaming writers, discard partial output on error.
pub fn write_body<W: Write>(
    out: &mut W,
    response: &Response,
    mut position: impl FnMut(&mut W, &Grouped) -> io::Result<()>,
) -> io::Result<()> {
    let v = &response.values;
    out.write_all(b"{\"marginSummary\":")?;
    summary(out, &v[..4])?;
    out.write_all(b",\"crossMarginSummary\":")?;
    summary(out, &v[4..8])?;
    out.write_all(b",\"crossMaintenanceMarginUsed\":")?;
    amount(out, v[8])?;
    out.write_all(b",\"withdrawable\":")?;
    amount(out, v[9])?;
    out.write_all(b",\"assetPositions\":[")?;
    for (index, row) in response.positions.rows.iter().enumerate() {
        if index != 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"type\":\"oneWay\",\"position\":")?;
        position(out, row)?;
        out.write_all(b"}")?;
    }
    write!(out, "],\"time\":{}}}", response.milliseconds)
}
