//! #115 0x2b91f90 with the independent account and reserve maps at
//! owner+0x60 and owner+0xa8. Valid unique-key snapshots only.
use account_batch::Context;
use account_response::{Resolved, Response};
use asset::Assets;
use position_cursor::Nodes;
use reserve_fold::Address;
use response_batch::Input;
use snapshot_response::{rows, Account};
use tier_binding::Snapshot;

pub struct Entry<'a> {
    pub row: &'a [u8; 152],
    pub slots: &'a [Input],
    pub nodes: &'a Nodes,
}

pub struct Owner<'a> {
    pub accounts: &'a [Entry<'a>],
    pub reserves: &'a [[u8; 112]],
    /// Byte at +0x509.
    pub cap: u8,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    Summary(summary_fold::Stop),
    Lookup(reserve_fold::Stop),
    Response(account_batch::Stop),
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Summary(summary_fold::Event),
    Account,
    Lookup(reserve_fold::Event),
    Reserve,
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// Logical lookup replaces native hashing. A miss uses the consumed fields
/// of the initialized empty account at 0x64fda80.
fn lookup(
    owner: &Owner<'_>,
    address: Address,
    marks: &[selection::MarkRow],
    report: &mut impl FnMut(Event),
) -> Result<i64, reserve_fold::Stop> {
    report(Event::Account);
    let selected = owner
        .accounts
        .iter()
        .find(|entry| entry.row[128..148] == address)
        .map(|entry| Account {
            words: std::array::from_fn(|i| word(entry.row, i * 8)),
            slots: entry.slots,
            nodes: entry.nodes,
        });
    let seed = selected.as_ref().map_or(0, |a| a.words[9] as i64);
    let positions = selected
        .iter()
        .flat_map(rows)
        .map(|row| row.map_err(|_| reserve_fold::Stop::Image));
    // Diagnostic and read callbacks share one ordered observer.
    let observer = std::cell::RefCell::new(report);
    reserve_fold::quantity(
        address,
        seed,
        positions,
        marks,
        owner.cap,
        |key| {
            observer.borrow_mut()(Event::Reserve);
            owner
                .reserves
                .iter()
                .find(|r| r[88..108] == key)
                .map(|r| word(r, 72))
        },
        |e| observer.borrow_mut()(Event::Lookup(e)),
    )
}

pub fn response(
    account: Account<'_>,
    context: Context<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
    owner: &Owner<'_>,
    address: Address,
    mut report: impl FnMut(Event),
) -> Result<Response, Stop> {
    let summaries = summary_fold::summaries(
        account.words[9] as i64,
        rows(&account),
        context.direct,
        tiers,
        |e| report(Event::Summary(e)),
    )
    .map_err(Stop::Summary)?;
    let account_word = lookup(owner, address, context.direct, &mut report).map_err(Stop::Lookup)?;
    account_response::response(
        account.words[..4].try_into().unwrap(),
        account.slots,
        account.nodes,
        context,
        assets,
        tiers,
        Resolved {
            summaries,
            account_word,
        },
    )
    .map_err(Stop::Response)
}
