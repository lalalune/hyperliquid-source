//! MessagePack writers of the node's agent tracker, written from their behaviour in node #115.
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A 20-byte account hash, written as 0x-prefixed lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User([u8; 20]);

impl Serialize for User {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}

/// Accounts and agents are separate newtypes over the 20-byte hash.
#[derive(Serialize)]
pub struct Account(User);
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Agent(User);

/// `Time` is a newtype over chrono's date-time, written as its RFC 3339 text.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(chrono::NaiveDateTime);

pub use extra::ExtraAgent;
mod extra {
    use super::*;
    #[derive(Serialize)]
    pub struct ExtraAgent {
        #[serde(rename = "n", skip_serializing_if = "String::is_empty")]
        name: String,
        #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
        valid_until: Option<Time>,
        #[serde(rename = "a")]
        address: User,
    }
}

/// One 56-byte slot of the ordered map: hash word, value, key.
pub struct Row<V>(u64, V, Account);
pub struct SeqMap<V>(Vec<Row<V>>, [u64; 6]);
fn pair<V>(r: &Row<V>) -> (&Account, &V) {
    (&r.2, &r.1)
}
pub struct Entries<'a, V>(std::slice::Iter<'a, Row<V>>);
impl<'a, V> Iterator for Entries<'a, V> {
    type Item = (&'a Account, &'a V);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(pair)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<'a, V> IntoIterator for &'a SeqMap<V> {
    type Item = (&'a Account, &'a V);
    type IntoIter = Entries<'a, V>;
    fn into_iter(self) -> Self::IntoIter {
        Entries(self.0.iter())
    }
}
impl<V: Serialize> Serialize for SeqMap<V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}

#[derive(Serialize)]
pub struct Tracker {
    user_to_extra_agents: SeqMap<Vec<ExtraAgent>>,
    agent_to_user: SeqMap<u64>,
    address_to_nonce_set: SeqMap<std::collections::BTreeSet<u64>>,
    user_to_pending_agent_removals: SeqMap<std::collections::BTreeSet<(Agent, Time)>>,
}
#[inline(never)]
fn save_tracker(g: &Tracker, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}


/// Further owners of the same fields: the node reaches each writer from more than one place.
#[derive(Serialize)]
pub struct Tracker2 {
    user_to_extra_agents: SeqMap<Vec<ExtraAgent>>,
    agent_to_user: SeqMap<u64>,
    address_to_nonce_set: SeqMap<std::collections::BTreeSet<u64>>,
    user_to_pending_agent_removals: SeqMap<std::collections::BTreeSet<(Agent, Time)>>,
}
#[inline(never)]
fn save_tracker2(g: &Tracker2, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[derive(Serialize)]
pub struct Tracker3 {
    user_to_pending_agent_removals: SeqMap<std::collections::BTreeSet<(Agent, Time)>>,
    user_to_extra_agents: SeqMap<Vec<ExtraAgent>>,
    timed_ids: Vec<(u64, Time)>,
    timed_names: Vec<(String, Time)>,
    timed_pairs: Vec<(u32, Time)>,
    #[cfg(feature = "agent-elements")]
    agent_ids: Vec<(Agent, u64)>,
    #[cfg(feature = "agent-elements")]
    agent_flags: Vec<(Agent, bool)>,
}
#[inline(never)]
fn save_tracker3(g: &Tracker3, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[cfg(feature = "epochs")]
mod epochs;

fn main() {
    #[cfg(feature = "epochs")]
    black_box(epochs::save_epochs as fn(&epochs::Epochs, &str) -> anyhow::Result<()>);
    black_box(save_tracker2 as fn(&Tracker2, &str) -> anyhow::Result<()>);
    black_box(save_tracker3 as fn(&Tracker3, &str) -> anyhow::Result<()>);
    black_box(save_tracker as fn(&Tracker, &str) -> anyhow::Result<()>);
}
