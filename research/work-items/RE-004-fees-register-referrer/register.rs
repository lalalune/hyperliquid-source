// SPDX-License-Identifier: MIT
use super::*;
use l1_map::Entry::{Occupied, Vacant};

#[inline(never)]
fn find<'a>(users: &'a Users, user: &Address) -> Option<&'a UserFees> {
    users.get(user)
}

pub fn register_referrer(
    tracker: &mut FeeTracker,
    user: Address,
    code: &str,
    quota: u64,
    modify: bool,
) -> Result<(), Failure> {
    if !modify {
        let row = find(&tracker.users, &user).ok_or_else(|| Failure::Volume)?;
        if row.volume.total_volume() < 1_000_000 {
            return Err(Failure::Volume);
        }
    }
    if code.len() > 100 {
        return Err(Failure::Length);
    }
    match tracker.referrers.entry(user) {
        Occupied(entry) => {
            if !modify {
                return Err(Failure::Registered);
            }
            let row = entry.into_mut();
            if let Some(&other) = tracker.codes.get(code) {
                if other != user {
                    return Err(Failure::Taken);
                }
            }
            tracker.codes.remove(&row.code);
            tracker.codes.insert(code.to_owned(), user);
            row.code = code.to_owned();
            row.quota = quota;
            row.period = 0;
        }
        Vacant(entry) => {
            let Vacant(index) = tracker.codes.entry(code.to_owned()) else {
                return Err(Failure::Taken);
            };
            entry.insert(Referrer {
                code: code.to_owned(),
                users: L1Map::default(),
                left: 0,
                period: 0,
                quota,
            });
            index.insert(user);
        }
    }
    Ok(())
}
