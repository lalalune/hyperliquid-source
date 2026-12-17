//! #115 0x2b91f90 normal response after resolving the three summary
//! calls and the separate signed account word. No native pointer ABI.
use account_batch::{collect_account, Context, Stop};
use asset::Assets;
use position_cursor::Nodes;
use response_batch::{Batch, Input};
use tier_binding::Snapshot;

pub struct Response {
    pub positions: Batch,
    pub values: [f64; 10],
    pub milliseconds: u64,
}

pub struct Resolved {
    /// Raw return words from 0x2b9201f, 0x2b9203b and 0x2b92057.
    pub summaries: [[u64; 4]; 3],
    /// RAX at 0x2b92081.
    pub account_word: i64,
}

pub fn response(
    header: [u64; 4],
    slots: &[Input],
    nodes: &Nodes,
    context: Context<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
    resolved: Resolved,
) -> Result<Response, Stop> {
    let (positions, milliseconds) = collect_account(header, slots, nodes, context, assets, tiers)?;
    let [a, b, c] = resolved.summaries;
    let signed = |v: u64| v as i64 as f64;
    let values = [
        signed(a[0]),
        a[2] as f64,
        signed(a[3]),
        a[1] as f64,
        signed(b[0]),
        b[2] as f64,
        signed(b[3]),
        b[1] as f64,
        c[1] as f64,
        resolved.account_word as f64,
    ]
    .map(|v| v / 1_000_000.0);
    Ok(Response {
        positions,
        values,
        milliseconds,
    })
}
