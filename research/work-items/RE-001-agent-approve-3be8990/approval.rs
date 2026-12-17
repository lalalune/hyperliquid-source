// The key is written as exactly twenty bytes, without an array length.
impl std::hash::Hash for Address {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

mod ap {
    use super::*;
    // Probe-only ABI check. Rust does not promise this layout across builds.
    const _: () = {
        const fn tag(value: Option<MainAgent>) -> u8 {
            // Const evaluation rejects a read of uninitialised padding.
            unsafe { (&raw const value).cast::<u8>().read() }
        }
        assert!(std::mem::size_of::<Option<MainAgent>>() == 36);
        assert!(std::mem::offset_of!(MainAgent, address) == 12);
        assert!(tag(None) == 0);
        assert!(
            tag(Some(MainAgent {
                until: None,
                address: Address::zero()
            })) == 1
        );
        assert!(
            tag(Some(MainAgent {
                until: Some(DT::MIN),
                address: Address::zero()
            })) == 1
        );
    };
    impl Tracker {
        #[inline(never)]
        pub fn approve(&mut self, user: &Address, now: &DT, next: &MainAgent) -> Result<(), E> {
            let old = if next.address == Address::zero() {
                self.main.swap_remove(user)
            } else if let Some(owner) = self.agent_to_user.get(&next.address) {
                if user != owner {
                    return Err(E::V84);
                }
                match self.main.get(user) {
                    Some(m) if next.address == m.address => {}
                    _ => return Err(E::V84),
                }
                self.main.insert(*user, *next);
                return Ok(());
            } else {
                self.agent_to_user.insert(next.address, *user);
                self.main.insert(*user, *next)
            };
            // SAFETY: the pinned layout above has an initialized low tag byte,
            // with bit zero set only for Some. Use it only in this static probe.
            if unsafe { (&raw const old).cast::<u8>().read() & 1 != 0 } {
                let old = unsafe { old.unwrap_unchecked() };
                let set = {
                    let mut s = BTreeSet::new();
                    s.insert((old.address, found::deadline(now, 6.0)));
                    s
                };
                self.erased.insert(*user, set);
            }
            Ok(())
        }
    }
}
