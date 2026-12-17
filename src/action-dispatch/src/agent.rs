//! Node #115 ApproveAgent3, from the central wrapper to the three writes.
use crate::{
    accounts::AccountState,
    schedule_cancel::Moment,
    selection::{load, ActionView, DispatchError, DispatchError::Rejected, HandlerContext},
};
use action_wire::Address;
use l1_shared::{
    agent_erase::{self, Agent, Followup, Moment as RemovalTime},
    chain_ext::{is_chain_privileged_address, ChainKind},
    nonce_set::EXPANDED_WINDOW_ADDRESSES,
};
use std::collections::{BTreeMap, BTreeSet};
use vaults::sub_account::{max_sub_accounts_for_volume, MIN_VOLUME_RAW};

const DAY: u32 = 86_400;

/// The primary and extra entries use an absent deadline for valid_forever.
/// A zero address with a name selects the removal call after date validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Update<'a> {
    Primary {
        agent: Address,
        valid_until: Option<Moment>,
    },
    Remove(&'a str),
    Extra {
        name: &'a str,
        agent: Address,
        valid_until: Option<Moment>,
        bonus: u64,
    },
}

fn after(now: Moment, delta: u32) -> Moment {
    let (day, seconds, nanos) = now.fields();
    let total = seconds + delta;
    Moment::new(day + (total / DAY) as i32, total % DAY, nanos).unwrap_or_else(Moment::maximum)
}

/// 0x44b7020. Only the final permanent marker requires a word boundary.
/// With no marker the original bytes, including whitespace, reach the writer.
fn parse(name: &str, now: Moment) -> Result<(&str, Option<Moment>), DispatchError> {
    if name.is_empty() {
        return Ok(("", Some(after(now, 14 * DAY))));
    }
    if let Some(prefix) = name.trim_end().strip_suffix("valid_forever") {
        if prefix.is_empty() || prefix.ends_with(char::is_whitespace) {
            return Ok((prefix.trim(), None));
        }
    }
    if name.contains("valid_forever") {
        return Err(Rejected(0x57));
    }
    let Some((prefix, digits)) = name.split_once("valid_until") else {
        return Ok((name, Some(after(now, 90 * DAY))));
    };
    // A second delimiter also fails this unsigned decimal parse.
    let millis = digits.trim().parse::<u64>().map_err(|_| Rejected(0x57))?;
    let deadline = Moment::from_unix_millis(millis).ok_or(Rejected(0x89))?;
    Ok((prefix.trim(), Some(deadline)))
}

impl AccountState {
    /// Original-key path at 0x2cf0c40 and 0x2c75620 after both shared checks.
    pub fn prepare_agent<'a>(
        &self,
        action: &ActionView<'a>,
        owner: Address,
        ctx: &HandlerContext,
    ) -> Result<Update<'a>, DispatchError> {
        let agent: Address = action
            .bytes
            .get(0x48..0x5c)
            .ok_or(DispatchError::Truncated)?
            .try_into()
            .unwrap();
        let name = if load(action.bytes, 8, 8)? == 1 << 63 {
            ""
        } else {
            action.text(8)?
        };
        let (days, seconds, nanos) = ctx.now.ok_or(DispatchError::MissingTime)?.parts();
        let now = Moment::new(days, seconds, nanos).ok_or(DispatchError::MissingTime)?;
        let (name, valid_until) = parse(name, now)?;
        // Include rows written since the volume snapshot. The +0x968
        // classification map is separate from these DEX and spot tables.
        let records = &ctx.cancel_volumes;
        if agent != [0; 20]
            && (records.perpetual.iter().any(|m| m.contains_key(&agent))
                || records.spot.contains_key(&agent)
                || self
                    .weight_ledger
                    .as_ref()
                    .is_some_and(|dex| dex.accounts.contains_key(&agent))
                || self.vaults.other_dex_users.contains(&agent)
                || self.rewards.spot.user_states.contains_key(&agent))
        {
            return Err(Rejected(0x55));
        }
        if let Some(end) = valid_until {
            if end < after(now, 6) || end > after(now, 180 * DAY) {
                return Err(Rejected(0x58));
            }
        }
        if self.agents.named.followups.contains_key(&owner) {
            return Err(Rejected(0x173));
        }
        if name.is_empty() {
            return Ok(Update::Primary { agent, valid_until });
        }
        if agent == [0; 20] {
            return Ok(Update::Remove(name));
        }
        let invalid = DispatchError::InvalidChain(ctx.mode_b9a);
        let chain = ChainKind::from_byte(ctx.mode_b9a).ok_or(invalid)?;
        let bonus = if is_chain_privileged_address(chain, &owner).map_err(|_| invalid)? {
            10
        } else {
            let total = self.sub_accounts.scaled_volume(owner, &ctx.cancel_volumes);
            if total < MIN_VOLUME_RAW {
                0
            } else {
                max_sub_accounts_for_volume(total)
            }
        };
        Ok(Update::Extra {
            name,
            agent,
            valid_until,
            bonus,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Primary {
    pub agent: Address,
    pub valid_until: Option<Moment>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub primary: BTreeMap<Address, Primary>,
    /// +0x3b38 and +0x3c10. Both primary and named replacements write
    /// this same follow-up set. Even a failed erase creates a name vector.
    pub named: agent_erase::State,
    /// +0x3b80. Displaced keys stay here pending a later cleanup.
    pub owners: BTreeMap<Address, Address>,
}

/// The erase helper preserves the twelve bytes between the name and key.
/// A zero date marks absence. Canonicalize the two unused words to zero.
fn deadline_bytes(deadline: Option<Moment>) -> [u8; 12] {
    let mut bytes = [0; 12];
    if let Some(time) = deadline {
        let (d, s, ns) = time.fields();
        bytes[..4]
            .copy_from_slice(&node115_daycount_date::node115_date_from_ce_days(d).to_le_bytes());
        bytes[4..8].copy_from_slice(&s.to_le_bytes());
        bytes[8..].copy_from_slice(&ns.to_le_bytes());
    }
    bytes
}

impl State {
    fn defer(&mut self, owner: Address, agent: Address, now: RemovalTime) {
        let row = Followup {
            agent,
            at: now.after_six_seconds(),
        };
        self.named.followups.insert(owner, BTreeSet::from([row]));
    }

    /// 0x3be8990. The existing reverse entry permits a deadline refresh
    /// only for the current primary of this owner.
    fn set_primary(
        &mut self,
        owner: Address,
        now: RemovalTime,
        next: Primary,
    ) -> Result<(), DispatchError> {
        let old = if next.agent == [0; 20] {
            self.primary.remove(&owner)
        } else if let Some(existing) = self.owners.get(&next.agent) {
            if *existing != owner || self.primary.get(&owner).map(|p| p.agent) != Some(next.agent) {
                return Err(Rejected(0x54));
            }
            self.primary.insert(owner, next);
            return Ok(());
        } else {
            self.owners.insert(next.agent, owner);
            self.primary.insert(owner, next)
        };
        if let Some(old) = old {
            self.defer(owner, old.agent, now);
        }
        Ok(())
    }

    /// 0x3be7200 checks key reuse before looking up the name. Only a new
    /// name consumes a slot, so replacements can succeed even above the cap.
    fn set_extra(
        &mut self,
        owner: Address,
        now: RemovalTime,
        next: Agent,
        bonus: u64,
    ) -> Result<(), DispatchError> {
        if !(1..=16).contains(&next.name.len()) {
            return Err(Rejected(0x56));
        }
        let key = next.address;
        if self.owners.contains_key(&key) {
            return Err(Rejected(0x59));
        }
        let rows = self.named.agents.entry(owner).or_default();
        if let Some(row) = rows.iter_mut().find(|a| a.name == next.name) {
            let prior = std::mem::replace(row, next);
            self.defer(owner, prior.address, now);
        } else {
            let cap = 3 + 2 * bonus;
            // 0x7c936d..0x7c93a9 matches just the final three constants
            // in 0x4228310, independent of chain and volume.
            if rows.len() as u64 >= cap && !EXPANDED_WINDOW_ADDRESSES[16..19].contains(&owner) {
                return Err(DispatchError::AgentLimit(cap));
            }
            rows.push(next);
        }
        self.owners.insert(key, owner);
        Ok(())
    }
}

impl AccountState {
    pub(crate) fn approve_agent(
        &mut self,
        action: &ActionView<'_>,
        owner: Address,
        ctx: &HandlerContext,
    ) -> Result<(), DispatchError> {
        let update = self.prepare_agent(action, owner, ctx)?;
        let (day, s, n) = ctx.now.ok_or(DispatchError::MissingTime)?.parts();
        let now = RemovalTime::new(day, s, n).ok_or(DispatchError::MissingTime)?;
        match update {
            Update::Primary { agent, valid_until } => {
                self.agents
                    .set_primary(owner, now, Primary { agent, valid_until })
            }
            Update::Remove(name) => {
                match agent_erase::erase(&mut self.agents.named, owner, name, now) {
                    0x1a2 => Ok(()),
                    code => Err(Rejected(code)),
                }
            }
            Update::Extra {
                name,
                agent,
                valid_until,
                bonus,
            } => {
                let next = Agent {
                    name: name.to_owned(),
                    address: agent,
                    opaque: deadline_bytes(valid_until),
                };
                self.agents.set_extra(owner, now, next, bonus)
            }
        }
        // On success 0x23703e0 collects the owner's open vaults. The caller
        // discards all temporary rows at 0x2c76270..0x2c76300.
    }
}
