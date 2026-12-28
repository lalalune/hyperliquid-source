//! API wallets: keys that act for an account after `approveAgent`.
//!
//! The rules are in `node115-agent-erase-state`. Here are the lookup of a
//! signer (`0x55fedb0`), the begin-block work (`0x3be8660` and `0x3be7fc0`) and
//! the stored form. Nonces are in the replay ledger, not in the tracker.

use std::collections::BTreeSet;
use std::num::NonZeroI32;

use action_wire::Address;
use chrono::{DateTime, Datelike, NaiveDate, TimeDelta, Timelike, Utc};
use global_constants::ChainName;
use l1_shared::chain_ext::{ChainKind, is_chain_privileged_address};
use node115_agent_erase_state::approval::Approval;
use node115_agent_erase_state::{Allowance, Moment, consume_pending, sweep_agents};
use node115_nonce_key_decode::sequence::pending::main_agent::{ExtraAgent, MainAgent};
use node115_nonce_key_decode::sequence::pending::main_map::{AgentState, Tracker};
use node115_nonce_key_decode::sequence::pending::reverse::LinkedState;
use node115_nonce_key_decode::sequence::pending::{State, Words};

use crate::engine::format_hex_20;
use crate::ledgers::{put, take};

/// `0x54bae83` takes this off both clocks before it compares their hours.
const SWEEP_DELAY: TimeDelta = TimeDelta::seconds(10);

/// A packed date, then seconds and nanoseconds.
type Time = (i32, (u32, u32));
type Deadline = Option<Time>;

/// A row of the `extraAgents` reply, in the form of `0x294a930`.
#[derive(Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedAgent {
    pub name: String,
    pub address: String,
    /// In milliseconds. Agents without an end have `null`.
    pub valid_until: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct Agents(pub(crate) Tracker);

/// The rows of the tracker are maps, so their order means nothing.
impl PartialEq for Agents {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}

fn from_words((date, seconds, nanos): Words) -> Time {
    (date.get(), (seconds, nanos))
}

fn to_words((date, (seconds, nanos)): Time) -> Result<Words, String> {
    Ok((NonZeroI32::new(date).ok_or("an agent time without a date")?, seconds, nanos))
}

fn to_agent((address, until): (Address, Deadline)) -> Result<MainAgent, String> {
    Ok(MainAgent { address, valid_until: until.map(to_words).transpose()? })
}

fn from_agent(agent: &MainAgent) -> (Address, Deadline) {
    (agent.address, agent.valid_until.map(from_words))
}

fn sorted<T: Ord>(rows: impl Iterator<Item = T>) -> Vec<T> {
    let mut rows: Vec<_> = rows.collect();
    rows.sort_unstable();
    rows
}

/// The packed date has the year and the day of the year.
fn millis((date, seconds, nanos): Words) -> Option<u64> {
    let (year, day) = (date.get() >> 13, (date.get() >> 4) & 0x1ff);
    let date = NaiveDate::from_yo_opt(year, day as u32)?;
    let at = date.and_hms_nano_opt(0, 0, 0, 0)?.and_utc() + TimeDelta::new(seconds.into(), nanos)?;
    Some(at.timestamp_millis().max(0) as u64)
}

fn utc(time_ms: u64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(time_ms.try_into().ok()?)
}

// INFERRED #115 RE-012-peer-ingress. The signed block can fall
// between two removal deadlines in the same millisecond.
fn moment(time_ms: u64, sub_ms_ns: u32) -> Option<Moment> {
    let at = utc(time_ms)?;
    Moment::new(at.num_days_from_ce(), at.num_seconds_from_midnight(), at.nanosecond() + sub_ms_ns)
}

impl Agents {
    pub fn new() -> Self {
        let state = State { nonces: Vec::new(), pending: Vec::new() };
        let linked = LinkedState { agent_to_user: Vec::new(), state };
        let agents = AgentState { user_to_main_agent: Vec::new(), linked };
        Self(Tracker { user_to_extra_agents: Vec::new(), agents })
    }

    /// The account that this key acts for. A key that expired or was replaced
    /// still does, until the begin-block work removes it.
    pub fn owner(&self, agent: &Address) -> Option<Address> {
        let rows = &self.0.agents.linked.agent_to_user;
        rows.iter().find(|(key, _)| key == agent).map(|(_, owner)| *owner)
    }

    /// The agent of this account that has no name, and its end in milliseconds.
    pub fn main(&self, owner: &Address) -> Option<(Address, Option<i64>)> {
        let (_, agent) = self.0.agents.user_to_main_agent.iter().find(|(user, _)| user == owner)?;
        Some((agent.address, agent.valid_until.and_then(millis).and_then(|ms| ms.try_into().ok())))
    }

    /// The agents of this account that have a name, also if they expired.
    pub fn named(&self, owner: &Address) -> Vec<NamedAgent> {
        let rows = self.0.user_to_extra_agents.iter().find(|(user, _)| user == owner);
        let row = |row: &ExtraAgent| NamedAgent {
            name: row.name.clone(),
            address: format_hex_20(&row.agent.address),
            valid_until: row.agent.valid_until.and_then(millis),
        };
        rows.map_or_else(Vec::new, |(_, agents)| agents.iter().map(row).collect())
    }

    /// `0x2c75620` and the writers behind it. `has_account` is about `agent`, and
    /// `volume` is that of the owner with its sub-accounts (`0x2c75f4f`).
    pub fn approve(
        &mut self,
        chain: ChainName,
        time_ms: u64,
        owner: Address,
        volume: u64,
        (agent, has_account): (Address, bool),
        name: Option<&str>,
    ) -> Result<Result<(), u16>, String> {
        self.approve_at(chain, (time_ms, 0), owner, volume, (agent, has_account), name)
    }

    pub(crate) fn approve_at(
        &mut self,
        chain: ChainName,
        (time_ms, sub_ms_ns): (u64, u32),
        owner: Address,
        volume: u64,
        (agent, has_account): (Address, bool),
        name: Option<&str>,
    ) -> Result<Result<(), u16>, String> {
        let kind = match chain {
            // `0x2c75c6c` reads the chain only for a named agent with a key,
            // and `0x46f3fc0` panics if it is local. Without a name
            // (`0x2c75b37`) or a key (`0x2c75c56`) no chain is read.
            ChainName::Local => None,
            ChainName::Sandbox => Some(ChainKind::Sandbox),
            ChainName::Testnet => Some(ChainKind::Testnet),
            ChainName::Mainnet => Some(ChainKind::Mainnet),
        };
        let allowance = match kind {
            Some(kind) if agent != [0; 20] && is_chain_privileged_address(kind, &owner)? => Allowance::ChainMember,
            _ => Allowance::Volume(volume),
        };
        let now = moment(time_ms, sub_ms_ns).ok_or("block time out of range")?;
        let request = Approval { owner, key: agent, raw_name: name, has_account, now };
        if kind.is_none() {
            // Keep the dispatcher's order: the name, account, deadline
            // and pending checks in `prepare` report their tags before
            // the chain is read for an extra agent.
            match request.prepare(&self.0) {
                Err(tag) => return Ok(Err(tag)),
                Ok((Some(_), next)) if next.address != [0; 20] => {
                    return Err("approving a named agent on the local chain".into());
                }
                Ok(_) => {}
            }
        }
        Ok(match request.apply(&mut self.0, allowance) {
            (node115_staking::STATUS_OK, _) => Ok(()),
            (tag, _) => Err(tag),
        })
    }

    /// Returns the keys that stop to act for an account. Keys that are due are
    /// removed first. When the hour changes, keys that expired get due.
    pub fn begin_block(&mut self, previous_ms: u64, time_ms: u64, sub_ms_ns: u32) -> Vec<Address> {
        let (Some(previous), Some(time), Some(now)) = (utc(previous_ms), utc(time_ms), moment(time_ms, sub_ms_ns))
        else {
            unreachable!("block times are checked in `plan`");
        };
        let keys = |tracker: &Tracker| -> BTreeSet<Address> {
            tracker.agents.linked.agent_to_user.iter().map(|row| row.0).collect()
        };
        let before = keys(&self.0);
        consume_pending(&mut self.0, now, &BTreeSet::new());
        let after = keys(&self.0);
        let hour = |at: DateTime<Utc>| (at - SWEEP_DELAY).hour();
        if hour(previous) != hour(time) {
            let owners = self.0.agents.linked.agent_to_user.iter().map(|row| row.1).collect();
            // The last argument is for the nonces, which are not in here.
            let clock = (NonZeroI32::MIN, 0, 0);
            sweep_agents(&mut self.0, &owners, now, clock);
        }
        before.difference(&after).copied().collect()
    }

    pub fn encode(&self) -> Vec<u8> {
        let Tracker { user_to_extra_agents: extra, agents } = &self.0;
        let mut out = Vec::new();
        put(&mut out, sorted(agents.user_to_main_agent.iter().map(|(u, a)| (*u, from_agent(a)))));
        let extra = extra.iter().map(|(user, rows)| {
            // Their order is part of the state.
            (*user, rows.iter().map(|row| (row.name.clone(), from_agent(&row.agent))).collect())
        });
        put(&mut out, sorted::<(Address, Vec<(String, (Address, Deadline))>)>(extra));
        put(&mut out, sorted(agents.linked.agent_to_user.iter().copied()));
        let pending = agents.linked.state.pending.iter().map(|(user, rows)| {
            (*user, rows.iter().map(|(key, at)| (*key, from_words(*at))).collect())
        });
        put(&mut out, sorted::<(Address, Vec<(Address, Time)>)>(pending));
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let mut out = Self::new();
        let Tracker { user_to_extra_agents: extra, agents } = &mut out.0;
        for (user, agent) in take::<Vec<(Address, (Address, Deadline))>>(input)? {
            agents.user_to_main_agent.push((user, to_agent(agent)?));
        }
        for (user, rows) in take::<Vec<(Address, Vec<(String, (Address, Deadline))>)>>(input)? {
            let row = |(name, agent)| Ok(ExtraAgent { name, agent: to_agent(agent)? });
            extra.push((user, rows.into_iter().map(row).collect::<Result<_, String>>()?));
        }
        agents.linked.agent_to_user = take(input)?;
        for (user, rows) in take::<Vec<(Address, Vec<(Address, Time)>)>>(input)? {
            let row = |(key, at)| Ok((key, to_words(at)?));
            let rows = rows.into_iter().map(row).collect::<Result<_, String>>()?;
            agents.linked.state.pending.push((user, rows));
        }
        Ok(out)
    }
}

#[cfg(test)]
impl Agents {
    const SAMPLE_TIME: u64 = 1_700_000_000_000;

    fn approved(rows: &[(u8, u8, Option<&str>)]) -> Self {
        let mut out = Self::new();
        for &(owner, agent, name) in rows {
            let agent = ([agent; 20], false);
            out.approve(ChainName::Testnet, Self::SAMPLE_TIME, [owner; 20], 0, agent, name).unwrap().unwrap();
        }
        out
    }

    pub fn sample() -> Self {
        Self::approved(&[
            (88, 89, None),
            (88, 91, Some("z")),
            (88, 90, Some("a valid_forever")),
            // The key that this replaces waits for its removal.
            (88, 92, None),
            (87, 93, Some("b")),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A restored node has other orders in memory, and must have the same root.
    #[test]
    fn the_stored_form_does_not_depend_on_the_order_of_owners() {
        let rows = [(3, 4, None), (3, 5, Some("x")), (3, 8, None), (1, 6, None), (1, 7, Some("y")), (1, 9, None)];
        let mut other = rows;
        other.rotate_left(3);
        assert_eq!(Agents::approved(&rows).encode(), Agents::approved(&other).encode());
    }

    #[test]
    fn named_agents_are_listed_in_the_order_of_their_approval() {
        let agents = Agents::sample();
        let rows = agents.named(&[88; 20]);
        let until = Agents::SAMPLE_TIME + 90 * 86_400_000;
        let rows: Vec<_> = rows.iter().map(|row| (row.name.as_str(), row.valid_until)).collect();
        assert_eq!(rows, [("z", Some(until)), ("a", None)]);
        assert!(agents.named(&[89; 20]).is_empty());
    }

    #[test]
    fn a_replaced_key_waits_for_its_removal_across_a_restart() {
        let bytes = Agents::sample().encode();
        let mut agents = Agents::decode(&mut &bytes[..]).unwrap();
        assert_eq!(agents.owner(&[89; 20]), Some([88; 20]));
        let later = Agents::SAMPLE_TIME + 6_000;
        assert_eq!(agents.begin_block(later, later, 0), [[89; 20]]);
        assert_eq!(agents.owner(&[89; 20]), None);
        assert_eq!(agents.owner(&[92; 20]), Some([88; 20]));
    }

    #[test]
    fn precise_replacement_removes_the_key_at_its_exact_deadline() {
        let mut agents = Agents::approved(&[(88, 89, None)]);
        agents.approve_at(
            ChainName::Testnet, (Agents::SAMPLE_TIME, 999_999),
            [88; 20], 0, ([92; 20], false), None,
        ).unwrap().unwrap();
        let bytes = agents.encode();
        let mut agents = Agents::decode(&mut &bytes[..]).unwrap();
        let later = Agents::SAMPLE_TIME + 6_000;
        assert!(agents.begin_block(later - 1, later, 999_998).is_empty());
        assert_eq!(agents.owner(&[89; 20]), Some([88; 20]));
        assert_eq!(agents.begin_block(later, later, 999_999), [[89; 20]]);
        assert_eq!(agents.owner(&[92; 20]), Some([88; 20]));
    }

    #[test]
    fn only_a_named_agent_is_refused_on_the_local_chain() {
        let (owner, agent) = ([88; 20], [89; 20]);
        let approve = |agents: &mut Agents, chain, key, name| {
            agents.approve(chain, Agents::SAMPLE_TIME, owner, 0, (key, false), name)
        };
        // The primary writer does not read the chain.
        let mut agents = Agents::new();
        assert_eq!(approve(&mut agents, ChainName::Local, agent, None), Ok(Ok(())));
        assert_eq!(agents.owner(&agent), Some(owner));
        // A named extra agent does, and is refused as a whole.
        let mut agents = Agents::new();
        assert!(approve(&mut agents, ChainName::Local, agent, Some("bot")).is_err());
        assert_eq!(agents.owner(&agent), None);
        // Removing a named agent does not read the chain either.
        let mut agents = Agents::new();
        assert_eq!(approve(&mut agents, ChainName::Testnet, agent, Some("bot")), Ok(Ok(())));
        assert_eq!(approve(&mut agents, ChainName::Local, [0; 20], Some("bot")), Ok(Ok(())));
        assert!(agents.named(&owner).is_empty());
        // A name the parser refuses keeps its tag on the local chain.
        let mut agents = Agents::new();
        assert_eq!(
            approve(&mut agents, ChainName::Local, agent, Some("botvalid_forever")),
            Ok(Err(0x57))
        );
    }
}
