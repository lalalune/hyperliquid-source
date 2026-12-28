//! Post-start changes to the order of agent maps. The ledger stores
//! values sorted by key. The named writer needs the original positions.
use super::{Address, BTreeMap, BTreeSet, SeqMap, Started, merge, put, take};

/// Insertions into the two owner maps keep their order. Expiring an
/// alias uses swap_remove in the reverse map and, unless the account has
/// its own usage, in the nonce map. A primary clear uses swap_remove
/// immediately. Each offset counts insertions in that map since the file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct AgentChanges {
    extra: Vec<Address>,
    pending: Vec<Address>,
    primary: Vec<Address>,
    cleared: Vec<(Address, u64)>,
    linked: Vec<Address>,
    removed: Vec<(Address, u64, Option<u64>)>,
}

impl AgentChanges {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        put(out, (self.extra.clone(), self.pending.clone(), self.linked.clone()));
        put(out, self.removed.clone());
        put(out, (self.primary.clone(), self.cleared.clone()));
    }

    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (extra, pending, linked) = take(input)?;
        let removed = take(input)?;
        let (primary, cleared) = take(input)?;
        let result = Self {
            extra,
            pending,
            linked,
            removed,
            primary,
            cleared,
        };
        let distinct = |v: &[Address]| v.iter().collect::<BTreeSet<_>>().len() == v.len();
        if result == Self::default() || !distinct(&result.extra) || !distinct(&result.pending) {
            return Err("invalid state-file agent order".into());
        }
        Ok(result)
    }

    pub(super) fn check(&self, rings: usize) -> Result<(), String> {
        let mut primary = 0;
        for &(_, at) in &self.cleared {
            if at < primary || at > self.primary.len() as u64 {
                return Err("invalid primary removal position".into());
            }
            primary = at;
        }
        let (mut agent, mut nonce) = (0, 0);
        for &(_, a, n) in &self.removed {
            let r = n.unwrap_or(nonce);
            if a < agent || a > self.linked.len() as u64 || r < nonce || r > rings as u64 {
                return Err("invalid state-file removal position".into());
            }
            (agent, nonce) = (a, r);
        }
        Ok(())
    }

    pub(super) fn primary<T>(&self, old: &mut SeqMap<T>, rows: BTreeMap<Address, T>, fallback: &[Address]) {
        if self.primary.is_empty() && self.cleared.is_empty() {
            merge(old, rows, fallback);
        } else {
            project(old, rows, &self.primary, self.cleared.iter().copied());
        }
    }

    pub(super) fn extra<T>(&self, old: &mut SeqMap<T>, rows: BTreeMap<Address, T>) {
        append_owners(old, rows, &self.extra);
    }

    pub(super) fn pending<T>(&self, old: &mut SeqMap<T>, rows: BTreeMap<Address, T>) {
        append_owners(old, rows, &self.pending);
    }

    pub(super) fn reverse<T>(&self, old: &mut SeqMap<T>, rows: BTreeMap<Address, T>) {
        project(
            old,
            rows,
            &self.linked,
            self.removed.iter().map(|&(key, at, _)| (key, at)),
        );
    }

    pub(super) fn rings<T>(&self, old: &mut SeqMap<T>, rows: BTreeMap<Address, T>, added: &[Address]) {
        project(
            old,
            rows,
            added,
            self.removed.iter().filter_map(|&(key, _, at)| at.map(|n| (key, n))),
        );
    }
}

impl Started {
    /// Each map can gain at most one row in an approval. A miss adds an
    /// empty list, even though it returns a rejection.
    pub(crate) fn agent_changes(
        &mut self,
        extra: Option<Address>,
        pending: Option<Address>,
        link: Option<Address>,
        primary: Option<(Address, bool)>,
    ) {
        // An empty extra row can disappear at an hourly sweep.
        // A pending owner can start a second wait after the first ends.
        for (rows, owner) in [
            (&mut self.agent_changes.extra, extra),
            (&mut self.agent_changes.pending, pending),
        ] {
            if let Some(user) = owner {
                rows.retain(|key| key != &user);
                rows.push(user);
            }
        }
        self.agent_changes.linked.extend(link);
        let edits = &mut self.agent_changes;
        match primary {
            Some((owner, true)) => edits.primary.push(owner),
            Some((owner, false)) => edits.cleared.push((owner, edits.primary.len() as u64)),
            None => {}
        }
    }

    pub(crate) fn agent_removed(&mut self, key: Address, nonce: bool) {
        let edits = &mut self.agent_changes;
        edits.removed.push((
            key,
            edits.linked.len() as u64,
            nonce.then_some(self.new_rings.len() as u64),
        ));
    }
}

fn append_owners<T>(old: &mut SeqMap<T>, rows: BTreeMap<Address, T>, added: &[Address]) {
    if !added.is_empty() {
        let replaced: BTreeSet<_> = added.iter().copied().collect();
        old.0.retain(|(user, _)| !replaced.contains(&user.0));
    }
    merge(old, rows, added);
}

/// Apply removals between the same insertions as in the runtime maps.
/// An account may retain its nonce ring after it stops acting for someone else.
fn project<T>(
    old: &mut SeqMap<T>,
    rows: BTreeMap<Address, T>,
    added: &[Address],
    mut removed: impl Iterator<Item = (Address, u64)>,
) {
    let Some(first) = removed.next() else {
        return merge(old, rows, added);
    };
    let mut order: Vec<_> = old.0.iter().map(|(user, _)| user.0).collect();
    let mut positions: BTreeMap<_, _> = order.iter().copied().enumerate().map(|(i, k)| (k, i)).collect();
    let mut cursor = 0;
    for (key, until) in std::iter::once(first).chain(removed) {
        let end = until as usize;
        for &k in &added[cursor..end] {
            if let std::collections::btree_map::Entry::Vacant(entry) = positions.entry(k) {
                entry.insert(order.len());
                order.push(k);
            }
        }
        cursor = end;
        if let Some(at) = positions.remove(&key) {
            order.swap_remove(at);
            if let Some(&moved) = order.get(at) {
                positions.insert(moved, at);
            }
        }
    }
    order.extend_from_slice(&added[cursor..]);
    old.0.clear();
    merge(old, rows, &order);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_positions_and_owner_lists_must_be_canonical() {
        let a = [11; 20];
        let b = [22; 20];
        let check = |edits: &AgentChanges| {
            let mut bytes = Vec::new();
            edits.encode(&mut bytes);
            let restored = AgentChanges::decode(&mut &bytes[..])?;
            restored.check(2)
        };
        let mut edits = AgentChanges::default();
        assert!(check(&edits).is_err());
        edits.extra.push(a);
        edits.pending.push(a);
        edits.linked.push(b);
        edits.removed.extend([(a, 0, Some(1)), (b, 1, Some(2))]);
        check(&edits).unwrap();
        for change in [
            AgentChanges {
                extra: vec![a, b, a],
                ..edits.clone()
            },
            AgentChanges {
                cleared: vec![(a, 1)],
                ..edits.clone()
            },
            AgentChanges {
                pending: vec![a, a],
                ..edits.clone()
            },
            AgentChanges {
                removed: vec![(a, 2, None)],
                ..edits.clone()
            },
            AgentChanges {
                removed: vec![(a, 0, Some(3))],
                ..edits.clone()
            },
            AgentChanges {
                removed: vec![(a, 1, None), (b, 0, None)],
                ..edits.clone()
            },
            AgentChanges {
                removed: vec![(a, 0, Some(1)), (b, 0, Some(0))],
                ..edits.clone()
            },
        ] {
            assert!(check(&change).is_err());
        }
        let mut bytes = Vec::new();
        edits.encode(&mut bytes);
        for n in 0..bytes.len() {
            assert!(AgentChanges::decode(&mut &bytes[..n]).is_err(), "cut at {n}");
        }
    }
}
