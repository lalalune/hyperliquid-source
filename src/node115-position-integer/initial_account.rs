//! #115 0x2b91fb5. Stable unique-key owner, completed lazy initialization.
use asset::Assets;
use cached_response::Market;
use lookup_response::{Event, Owner, Stop};
use reserve_fold::Address;
use snapshot_response::Account;
use tier_binding::Snapshot;

/// A supplied R8 bypasses only the first search. The later quantity
/// reader always receives the original owner and requested address.
pub fn response(
    supplied: Option<Account<'_>>,
    market: Market<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
    owner: &Owner<'_>,
    address: Address,
    constructor: impl FnMut(Address, u64, bool) -> i64,
    mut report: impl FnMut(Event),
) -> Result<account_response::Response, Stop> {
    let empty = position_cursor::Nodes::new();
    let account = supplied.unwrap_or_else(|| {
        report(Event::Account);
        match owner.accounts.iter().find(|e| e.row[128..148] == address) {
            Some(e) => Account {
                words: std::array::from_fn(|i| {
                    u64::from_le_bytes(e.row[8 * i..8 * i + 8].try_into().unwrap())
                }),
                slots: e.slots,
                nodes: e.nodes,
            },
            // First 80 bytes written by 0x44e9f40.
            None => Account {
                words: [0, 8, 0, 0, 0, 0, 8, 0, 0, 0],
                slots: &[],
                nodes: &empty,
            },
        }
    });
    cached_response::response(
        account,
        market,
        assets,
        tiers,
        owner,
        address,
        constructor,
        report,
    )
}
