//! #115 take first removes from tracker +0x38, before looking at +0x18.
//! Logical unique-key storage; native ring/tree layout and allocation excluded.
use node115_twap_finish::{Prepared, Route, Stop, Tracker, User};
use std::collections::BTreeMap;

/// Opaque alternative record. Native result byte +8 == 2 denotes absence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record([u8; 0x58]);
impl Record {
    pub fn new(bytes: [u8; 0x58]) -> Option<Self> {
        (bytes[8] != 2).then_some(Self(bytes))
    }
    pub fn bytes(&self) -> &[u8; 0x58] {
        &self.0
    }
}

/// Projection of the separate user map at tracker +0x38.
/// Empty users are allowed: a removal attempt prunes them even on an ID miss.
pub type Secondary = BTreeMap<User, BTreeMap<u64, Record>>;

/// Both 0x5a11970 (spot) and 0x5a11b80 (perpetual) follow this transition.
pub fn take_secondary(map: &mut Secondary, user: &User, id: u64) -> Option<Record> {
    let orders = map.get_mut(user)?;
    let result = orders.remove(&id);
    if orders.is_empty() {
        map.remove(user);
    }
    result
}

/// Retains caller-owned finish inputs for the unrecovered alternative builder.
#[derive(Debug)]
pub struct SecondaryTaken {
    pub record: Record,
    pub user: User,
    pub id: u64,
    pub moment: [u8; 12],
    pub reason: Vec<u8>,
}

#[derive(Debug)]
pub enum Taken {
    /// Native take zeroes its 16-byte head and copies these bytes at +0x10.
    Secondary(SecondaryTaken),
    Live(Prepared),
}

/// Join the previously external precheck to the existing live finish recovery.
/// A secondary hit returns before live lookup or the perpetual market bound.
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    secondary: &mut Secondary,
    live: &mut Tracker,
    user: User,
    id: u64,
    route: Route,
    market_count: u64,
    moment: [u8; 12],
    reason: Vec<u8>,
) -> Result<Taken, Stop> {
    if let Some(record) = take_secondary(secondary, &user, id) {
        return Ok(Taken::Secondary(SecondaryTaken {
            record,
            user,
            id,
            moment,
            reason,
        }));
    }
    node115_twap_finish::prepare(live, user, id, route, market_count, moment, reason)
        .map(Taken::Live)
}
