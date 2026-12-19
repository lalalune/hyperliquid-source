use super::{Address, BTreeSet, Moment, Vec, remove_named};
use core::num::NonZeroI32;
use node115_daycount_date::node115_date_from_ce_days;
use node115_nonce_key_decode::sequence::pending::{
    Words,
    main_agent::{ExtraAgent, MainAgent},
    main_map::Tracker,
};

// Decoded maps have unique owners. Keep their wire order on replacement.
fn entry<T: Default>(rows: &mut Vec<(Address, T)>, owner: Address) -> &mut T {
    let index = rows
        .iter()
        .position(|row| row.0 == owner)
        .unwrap_or_else(|| {
            rows.push((owner, T::default()));
            rows.len() - 1
        });
    &mut rows[index].1
}

/// Apply 0x3be79a0 to a successful read_agent_tracker result. The owner
/// lookup at +0x48 creates an empty vector even on a miss. Only a hit
/// reaches the singleton write at +0x120. Retain decoded expiry values.
pub fn erase_decoded(tracker: &mut Tracker, owner: Address, name: &str, now: Moment) -> u16 {
    let rows = entry(&mut tracker.user_to_extra_agents, owner);
    let Some(removed) = remove_named(rows, name, |a| &a.name) else {
        return 0x5c;
    };
    schedule(tracker, owner, removed.agent.address, now);
    0x1a2
}

fn schedule(tracker: &mut Tracker, owner: Address, displaced: Address, now: Moment) {
    *entry(&mut tracker.agents.linked.state.pending, owner) =
        BTreeSet::from([(displaced, words(now.after_six_seconds()))]);
}

pub(super) fn words(moment: Moment) -> Words {
    let (day, second, nanos) = moment.parts();
    let packed = NonZeroI32::new(node115_date_from_ce_days(day) as i32)
        .expect("Moment always carries a representable date");
    (packed, second, nanos)
}

pub(super) fn blocked(tracker: &Tracker, owner: Address) -> bool {
    tracker
        .agents
        .linked
        .state
        .pending
        .iter()
        .any(|row| row.0 == owner)
}

/// Named zero-key path from the pending-owner check at 0x2c75ac7.
/// The caller has already resolved the name and validated the deadline.
pub fn clear_named(tracker: &mut Tracker, owner: Address, name: &str, now: Moment) -> u16 {
    if blocked(tracker, owner) {
        return 0x173;
    }
    erase_decoded(tracker, owner, name, now)
}

/// Primary path from the same check. Accept a validated expiry and key.
pub fn write_primary(tracker: &mut Tracker, owner: Address, next: MainAgent, now: Moment) -> u16 {
    if blocked(tracker, owner) {
        return 0x173;
    }
    approve_primary(tracker, owner, next, now)
}

/// Apply 0x3be8990, the primary write behind the pending-owner check.
/// Zero clears the primary. Displaced reverse bindings survive until cleanup.
pub fn approve_primary(tracker: &mut Tracker, owner: Address, next: MainAgent, now: Moment) -> u16 {
    let primary = &mut tracker.agents.user_to_main_agent;
    let current = primary.iter().position(|row| row.0 == owner);
    let reverse = &mut tracker.agents.linked.agent_to_user;
    let key = next.address;
    let displaced = if key == [0; 20] {
        current.map(|i| primary.swap_remove(i).1)
    } else if let Some((_, user)) = reverse.iter().find(|row| row.0 == key) {
        let Some(i) = current else { return 0x54 };
        if *user != owner || primary[i].1.address != key {
            return 0x54;
        }
        primary[i].1 = next;
        None
    } else {
        reverse.push((key, owner));
        match current {
            Some(i) => Some(core::mem::replace(&mut primary[i].1, next)),
            None => {
                primary.push((owner, next));
                None
            }
        }
    };
    if let Some(old) = displaced {
        schedule(tracker, owner, old.address, now);
    }
    0x1a2
}

/// Inputs already resolved by the chain lookup or owner/child volume sum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Allowance {
    ChainMember,
    Volume(u64),
}

impl Allowance {
    /// Value passed in R9 to the named writer.
    pub fn bonus(self) -> u64 {
        match self {
            Self::ChainMember => 10,
            Self::Volume(v) if v < 10_000_000 => 0,
            Self::Volume(v) => 10 + (v / 10_000_000_000).min(70),
        }
    }
}

// Public owner constants compared at 0x3be761e..0x3be76ae.
const UNLIMITED: [Address; 3] = [
    [
        0x67, 0x7d, 0x83, 0x1a, 0xef, 0x53, 0x28, 0x19, 0x08, 0x52, 0xe2, 0x4f, 0x13, 0xc4, 0x6c,
        0xac, 0x05, 0xf9, 0x84, 0xe7,
    ],
    [
        0x3c, 0x83, 0xa5, 0xca, 0xe3, 0x2a, 0x05, 0xe8, 0x8c, 0xa6, 0xa0, 0x35, 0x0e, 0xdb, 0x54,
        0x01, 0x94, 0x85, 0x1a, 0x76,
    ],
    [
        0x4d, 0xbf, 0x39, 0x4d, 0xa4, 0xb3, 0x48, 0xb8, 0x8e, 0x80, 0x90, 0xd2, 0x20, 0x51, 0xaf,
        0x83, 0xe4, 0xcb, 0xae, 0xf4,
    ],
];

/// Apply an already parsed approval after account checks at 0x2c75620.
/// None selects the primary writer. Use a canonical decoded deadline.
/// Return the internal status and the additional u64 carried by 0x5a.
pub fn apply_approval(
    tracker: &mut Tracker,
    owner: Address,
    name: Option<alloc::string::String>,
    next: MainAgent,
    now: Moment,
    allowance: Allowance,
) -> (u16, Option<u64>) {
    if let Err(status) = check_deadline(&next, now) {
        return (status, None);
    }
    write_approved(tracker, owner, name, next, now, allowance)
}

pub(super) fn check_deadline(next: &MainAgent, now: Moment) -> Result<(), u16> {
    if let Some(deadline) = next.valid_until {
        let (day, second, nanos) = now.parts();
        let upper = Moment::new(day + 180, second, nanos % 1_000_000_000).unwrap_or(Moment::MAX);
        if !(words(now.after_six_seconds())..=words(upper)).contains(&deadline) {
            return Err(0x58);
        }
    }
    Ok(())
}

pub(super) fn write_approved(
    tracker: &mut Tracker,
    owner: Address,
    name: Option<alloc::string::String>,
    next: MainAgent,
    now: Moment,
    allowance: Allowance,
) -> (u16, Option<u64>) {
    let Some(name) = name else {
        return (write_primary(tracker, owner, next, now), None);
    };
    let key = next.address;
    if key == [0; 20] {
        return (clear_named(tracker, owner, &name, now), None);
    }
    if blocked(tracker, owner) {
        return (0x173, None);
    }
    approve_named(tracker, owner, name, next, now, allowance.bonus())
}

/// Apply 0x3be7200, the named write behind the pending-owner and zero-key
/// checks. R9 carries the bonus; the row limit saturates at u64::MAX.
pub fn approve_named(
    tracker: &mut Tracker,
    owner: Address,
    name: alloc::string::String,
    next: MainAgent,
    now: Moment,
    bonus: u64,
) -> (u16, Option<u64>) {
    let key = next.address;
    if !(1..=16).contains(&name.len()) {
        return (0x56, None);
    }
    if tracker
        .agents
        .linked
        .agent_to_user
        .iter()
        .any(|row| row.0 == key)
    {
        return (0x59, None);
    }
    let rows = entry(&mut tracker.user_to_extra_agents, owner);
    if let Some(row) = rows.iter_mut().find(|r| r.name == name) {
        let displaced = core::mem::replace(&mut row.agent, next);
        schedule(tracker, owner, displaced.address, now);
    } else {
        let cap = bonus.saturating_mul(2).saturating_add(3);
        if rows.len() as u64 >= cap && !UNLIMITED.contains(&owner) {
            return (0x5a, Some(cap));
        }
        rows.push(ExtraAgent { name, agent: next });
    }
    tracker.agents.linked.agent_to_user.push((key, owner));
    (0x1a2, None)
}

/// Apply 0x3be7fc0 after the caller's pending pass and maintenance gate.
/// Supply the owner keys returned by 0x2a8ccc0, the deadline clock from
/// RCX and the separate exchange clock at +0x60 used for nonce aging.
pub fn sweep_agents(
    tracker: &mut Tracker,
    owners: &BTreeSet<Address>,
    now: Moment,
    exchange_clock: Words,
) {
    let cutoff = words(now);
    let mut removed = BTreeSet::new();
    let mut keep = |owner: &Address, agent: &MainAgent| {
        if owners.contains(owner) && agent.valid_until.is_none_or(|end| end >= cutoff) {
            true
        } else {
            removed.insert(agent.address);
            false
        }
    };
    tracker
        .agents
        .user_to_main_agent
        .retain(|(owner, agent)| keep(owner, agent));
    tracker.user_to_extra_agents.retain_mut(|(owner, rows)| {
        rows.retain(|row| keep(owner, &row.agent));
        !rows.is_empty()
    });

    // The reverse pass selects pairs independently. A missing reverse
    // binding cannot synthesize a pending entry from a forward row.
    let linked = &mut tracker.agents.linked;
    let pairs: BTreeSet<_> = linked
        .agent_to_user
        .iter()
        .copied()
        .filter(|(key, owner)| !owners.contains(owner) || removed.contains(key))
        .collect();
    let deadline = words(now.after_six_seconds());
    for (key, owner) in pairs {
        entry(&mut linked.state.pending, owner).insert((key, deadline));
    }
    super::nonce::prune_nonces(tracker, exchange_clock);
}
