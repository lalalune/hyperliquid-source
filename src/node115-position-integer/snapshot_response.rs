//! Resolved account path at #115 0x2b91ff5. Both readers use the
//! same account and market snapshot. No native pointer dereferences.
use account_batch::Context;
use account_response::{Resolved, Response};
use asset::Assets;
use position_cursor::Nodes;
use response_batch::Input;
use summary_fold::{Event, Stop as Fold};
use tier_binding::Snapshot;

#[derive(Debug, PartialEq)]
pub enum Stop {
    Summary(Fold),
    Response(account_batch::Stop),
}

pub struct Account<'a> {
    /// First 80 bytes including position descriptor and signed seed.
    pub words: [u64; 10],
    pub slots: &'a [Input],
    pub nodes: &'a Nodes,
}

/// Forward rows shared by all four passes, each with its own account header.
pub fn rows<'a>(
    account: &Account<'a>,
) -> impl Iterator<Item = Result<summary_fold::Position, Fold>> + Clone + 'a {
    let slots = account.slots;
    let nodes = account.nodes;
    let header = account.words[..4].try_into().unwrap();
    let [capacity, base, head, len] = header;
    let mut state = position_input::initialize(header);
    let mut remaining = len;
    std::iter::from_fn(move || {
        if state[0] != 2 {
            return position_cursor::advance(&mut state, nodes)
                .map_err(|_| Fold::Image)
                .transpose();
        }
        if remaining == 0 {
            return None;
        }
        if len > capacity
            || base == 0
            || capacity > slots.len() as u64
            || head >= capacity.saturating_mul(2)
        {
            return Some(Err(Fold::Image));
        }
        if state[1] == state[2] {
            state[1] = state[3];
            state[2] = state[4];
        }
        let address = state[1];
        state[1] = address.wrapping_add(72);
        remaining -= 1;
        let index = address.wrapping_sub(base) / 72;
        Some(
            slots
                .get(index as usize)
                .map(|row| {
                    (
                        u64::from_le_bytes(row[..8].try_into().unwrap()),
                        row[8..68].try_into().unwrap(),
                    )
                })
                .ok_or(Fold::Image),
        )
    })
}

pub fn response(
    account: Account<'_>,
    context: Context<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
    account_word: impl FnOnce() -> i64,
    report: impl FnMut(Event),
) -> Result<Response, Stop> {
    let rows = rows(&account);
    let Account {
        words,
        slots,
        nodes,
    } = account;
    let header = words[..4].try_into().unwrap();
    let summaries = summary_fold::summaries(words[9] as i64, rows, context.direct, tiers, report)
        .map_err(Stop::Summary)?;
    let resolved = Resolved {
        summaries,
        account_word: account_word(),
    };
    account_response::response(header, slots, nodes, context, assets, tiers, resolved)
        .map_err(Stop::Response)
}
