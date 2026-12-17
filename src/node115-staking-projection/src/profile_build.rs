//! Validator profile output of a selected #115 epoch.
mod growth;
mod release;
pub use release::visit_releases;
use super::{
    profile_insert::{insert, Outcome},
    project_members,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    DuplicateAssertion,
    NeedsSplit,
    InvalidView,
}

/// Build the set header returned at output+8 on a successful epoch hit.
/// Supply a fresh leaf and its nonzero native address. The empty result
/// has no defined height (encoded here as zero). On error the workspace
/// contains the inserted prefix and must not be published as a result.
pub fn build<'a>(
    epoch: &[u8; 48],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    leaf: &mut [u8; 0x220],
    address: u64,
) -> Result<[u8; 24], Stop> {
    build_in(epoch, resolve, leaf, address)
}

/// Construct the profile set using contiguous scratch space starting at address.
/// The first leaf takes 544 bytes. Its split needs another leaf and a 640-byte
/// root. NeedsSplit leaves the accepted prefix intact if growth cannot proceed.
pub fn build_in<'a>(
    epoch: &[u8; 48],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    arena: &mut [u8],
    address: u64,
) -> Result<[u8; 24], Stop> {
    let mut header = [0; 24];
    let mut used = growth::LEAF;
    let mut reason = Stop::InvalidView;
    project_members(epoch, resolve, |row| {
        reason = match insert(&mut header, arena, address, Some(address), row)? {
            Outcome::Inserted => return Some(()),
            Outcome::Duplicate => Stop::DuplicateAssertion,
            Outcome::NeedsSplit => {
                if growth::split(&mut header, arena, address, row, &mut used)? {
                    return Some(());
                }
                Stop::NeedsSplit
            }
        };
        None
    })
    .ok_or(reason)?;
    Ok(header)
}
