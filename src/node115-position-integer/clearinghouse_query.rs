//! #115 0x297bb50. Read-only projection of a stable clearinghouse snapshot.
use asset::Assets;
use lookup_response::{Event, Owner};
use node115_info_request_value::InfoRequest;
use reserve_fold::Address;
use selection::MarkRow;
use tier_binding::Snapshot;

pub struct House<'a> {
    /// None for the sentinel variant at +0x378.
    pub name: Option<&'a str>,
    pub owner: Owner<'a>,
    pub marks: &'a [MarkRow],
    pub tiers: &'a Snapshot<'a>,
    pub assets: &'a Assets<'a>,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    Length(usize), // error tag 0x158
    Missing,       // error tag 0x156
    EmptyRoot,     // non-returning edge at 0x446b04d
    Response(lookup_response::Stop),
}

/// Other request arms are left to the caller. State points to the
/// resolved indirect view including the packed date at offset 96.
pub fn query(
    request: &InfoRequest<'_>,
    houses: &[House<'_>],
    state: &[u8],
    groups: &[&[MarkRow]],
    helper: &dyn Fn(u64, &[u8; 60]) -> i64,
    constructor: impl FnMut(Address, u64, bool) -> i64,
    report: impl FnMut(Event),
) -> Option<Result<account_response::Response, Stop>> {
    let InfoRequest::ClearinghouseState { user, dex } = request else {
        return None;
    };
    if dex.len() > 100 {
        return Some(Err(Stop::Length(dex.len())));
    }
    let house = if dex.is_empty() {
        houses.first().ok_or(Stop::EmptyRoot)
    } else {
        houses
            .iter()
            .find(|h| h.name == Some(*dex))
            .ok_or(Stop::Missing)
    };
    Some(house.and_then(|h| {
        let market = cached_response::Market {
            // Only the zero discriminant is consumed. The pointer is
            // represented separately by the borrowed state.
            descriptor: &[0; 16],
            indirect: state,
            direct: h.marks,
            groups,
            helper,
        };
        initial_account::response(
            None,
            market,
            h.assets,
            h.tiers,
            &h.owner,
            *user,
            constructor,
            report,
        )
        .map_err(Stop::Response)
    }))
}
