mod named {
    use super::*;
    impl Tracker {
        #[inline(never)]
        pub fn approve_named(
            &mut self,
            user: &Address,
            now: &DT,
            agent: Agent,
            bonus: u64,
        ) -> Result<(), E> {
            if agent.name.is_empty() || agent.name.len() > 16 {
                return Err(E::V86);
            }
            let address = &agent.address;
            if self.agent_to_user.get(address).is_some() {
                return Err(E::V89);
            }
            let key = agent.address;
            let rows = self.agents.entry(*user).or_default();
            if let Some(row) = rows.iter_mut().find(|r| r.name == agent.name) {
                let old = row.address;
                let _previous;
                *row = agent;
                let set = {
                    let mut pending = BTreeSet::new();
                    let until = found::deadline(now, 6.0);
                    pending.insert((old, until));
                    pending
                };
                _previous = self.erased.insert(*user, set);
            } else {
                let cap = bonus.saturating_mul(2).saturating_add(3);
                if !UNLIMITED.contains(user) && rows.len() as u64 >= cap {
                    LazyLock::force(&LU);
                    return Err(E::V90(cap));
                }
                rows.push(agent);
            }
            self.agent_to_user.insert(key, *user);
            Ok(())
        }
    }
}
