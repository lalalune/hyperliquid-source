//! Inputs to node #115 spot balance guards, reconstructed from their callers.
#![forbid(unsafe_code)]

pub mod caller_inputs;
pub mod collector;
pub mod selection;
pub mod storage;
pub mod producer;

/// Collect spot balances for the selected pair and check the second user's
/// request. Accounts must be supplied in partition merge order.
pub fn guarded_accounts<'a>(
    links: &[[u64; 15]],
    records: &[[u64; 20]],
    key: u64,
    other: u64,
    accounts: impl IntoIterator<Item = ([u8; 20], producer::Balances<'a>)>,
    report: impl FnMut(u32),
    guard: impl FnOnce(&[u8; 20], usize, u64) -> Result<u64, u8>,
) -> Result<storage::Storage, u8> {
    storage::guarded(
        links,
        records,
        key,
        other,
        |keys| {
            let mut rows = Vec::new();
            producer::fold(keys, accounts, &mut rows);
            rows
        },
        report,
        guard,
    )
}
