//! #115 0x2b91f90. One resolved account, stable snapshot and normal
//! helper returns. Flat storage starts at the header's base address.
use asset::Assets;
use position_cursor::Nodes;
use response_batch::{Batch, Input, View};
use selection::MarkRow;
use tier_binding::Snapshot;

pub struct Context<'a> {
    pub descriptor: &'a [u8; 16],
    pub direct: &'a [MarkRow],
    // The non-null descriptor +8 pointer is already resolved here.
    pub indirect: &'a [u8],
    pub groups: &'a [&'a [MarkRow]],
    pub words: &'a dyn Fn(u64, &[u8; 60]) -> (i64, i64),
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    Image,
    Batch(tree_batch::Stop),
}

// Packed year, one-based ordinal and flags, then seconds and nanos.
// Even the maximum encoded year fits in signed milliseconds.
fn millis(time: &[u8]) -> u64 {
    let field = |i| u32::from_le_bytes(time[i..i + 4].try_into().unwrap());
    let date = field(0);
    let years = i64::from(date as i32 >> 13) - 1;
    let days = years * 365 + years.div_euclid(4) - years.div_euclid(100)
        + years.div_euclid(400)
        + i64::from((date >> 4) & 511)
        - 719163;
    let seconds = days * 86400 + i64::from(field(4));
    (seconds * 1000 + i64::from(field(8) / 1_000_000)).max(0) as u64
}

pub fn collect_account(
    header: [u64; 4],
    slots: &[Input],
    nodes: &Nodes,
    context: Context<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
) -> Result<(Batch, u64), Stop> {
    let (view, time) = if context.descriptor[0] != 0 {
        (View::Direct(context.direct), &context.descriptor[4..])
    } else {
        let time = context.indirect.get(96..108).ok_or(Stop::Image)?;
        (
            View::Grouped {
                groups: context.groups,
                words: context.words,
            },
            time,
        )
    };
    let mut state = position_input::initialize(header);
    let batch = if state[0] == 2 {
        let [capacity, base, head, len] = header;
        if len > capacity
            || (len != 0
                && (base == 0
                    || head >= capacity.saturating_mul(2)
                    || capacity > slots.len() as u64))
        {
            return Err(Stop::Image);
        }
        let index = |addr: u64| {
            let offset = addr.checked_sub(base).ok_or(Stop::Image)?;
            Ok((offset / 72) as usize)
        };
        let first = slots
            .get(index(state[1])?..index(state[2])?)
            .ok_or(Stop::Image)?;
        let last = slots.get(..index(state[4])?).ok_or(Stop::Image)?;
        if (first.len() + last.len()) as u64 != len {
            return Err(Stop::Image);
        }
        response_batch::collect([first, last], view, assets, tiers)
            .map_err(|e| Stop::Batch(tree_batch::Stop::Producer(e)))?
    } else {
        tree_batch::collect_tree(&mut state, nodes, view, assets, tiers).map_err(Stop::Batch)?
    };
    Ok((batch, millis(time)))
}
