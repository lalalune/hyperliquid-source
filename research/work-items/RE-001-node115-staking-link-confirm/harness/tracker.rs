// SPDX-License-Identifier: MIT
//! Links between a trading user and a staking user.
use crate::l1_map::L1Map;
use crate::status::Status;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);

/// State of one user, 0x15 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StakingLink {
    /// The trading user asked for this staking user.
    Requested { staking_user: Address },
    TradingUser { staking_user: Address },
    StakingUser { trading_user: Address },
}

/// The pair that the staking user confirms.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Link {
    pub staking_user: Address,
    pub trading_user: Address,
}

#[repr(C)]
#[derive(Default)]
pub struct LinkTracker {
    pub links: L1Map<Address, StakingLink>,
}

impl LinkTracker {
    fn requested(&self, trading_user: Address, by: &Address) -> bool {
        match self.links.get(&trading_user) {
            Some(&StakingLink::Requested { staking_user }) => *by == staking_user,
            _ => false,
        }
    }

    fn link(&self, user: Address) -> Option<&StakingLink> {
        self.links.get(&user)
    }

    /// 0x469fe90
    #[inline(never)]
    pub fn confirm(&mut self, link: &Link) -> Result<(), Status> {
        if !self.requested(link.trading_user, &link.staking_user) {
            return Err(Status::Invalid("Trading user must request before staking user".to_string()));
        }
        let staking = link.staking_user;
        match self.link(staking) {
            None | Some(StakingLink::Requested { .. }) => {}
            Some(_) => return Err(Status::Invalid("Staking user already has a link established".to_string())),
        }
        self.links.insert(link.trading_user, StakingLink::TradingUser { staking_user: link.staking_user });
        self.links.insert(staking, StakingLink::StakingUser { trading_user: link.trading_user });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn user(n: u8) -> Address {
        Address([n; 20])
    }
    fn text(r: Result<(), Status>) -> Option<String> {
        match r {
            Err(Status::Invalid(s)) => Some(s),
            Err(_) => panic!("other status"),
            Ok(()) => None,
        }
    }
    const LINK: Link = Link { staking_user: user(2), trading_user: user(1) };

    #[test]
    fn needs_the_request_of_the_same_pair() {
        let mut t = LinkTracker::default();
        let missing = Some("Trading user must request before staking user".to_string());
        assert_eq!(text(t.confirm(&LINK)), missing);
        for wrong in [
            StakingLink::Requested { staking_user: user(3) },
            StakingLink::TradingUser { staking_user: user(2) },
            StakingLink::StakingUser { trading_user: user(2) },
        ] {
            t.links.insert(user(1), wrong);
            assert_eq!(text(t.confirm(&LINK)), missing);
            assert_eq!(t.links.get(&user(1)), Some(&wrong));
            assert_eq!(t.links.get(&user(2)), None);
        }
    }

    #[test]
    fn rejects_a_linked_staking_user() {
        for old in [StakingLink::TradingUser { staking_user: user(9) }, StakingLink::StakingUser { trading_user: user(9) }] {
            let mut t = LinkTracker::default();
            t.links.insert(user(1), StakingLink::Requested { staking_user: user(2) });
            t.links.insert(user(2), old);
            assert_eq!(text(t.confirm(&LINK)), Some("Staking user already has a link established".to_string()));
            assert_eq!(t.links.get(&user(1)), Some(&StakingLink::Requested { staking_user: user(2) }));
            assert_eq!(t.links.get(&user(2)), Some(&old));
        }
    }

    #[test]
    fn links_both_users_in_both_storage_forms() {
        for rows in [0u8, 100] {
            for own_request in [false, true] {
                let mut t = LinkTracker::default();
                for n in 0..rows {
                    t.links.insert(user(100 + n), StakingLink::Requested { staking_user: user(0) });
                }
                assert_eq!(t.links.is_large(), rows > 64);
                t.links.insert(user(1), StakingLink::Requested { staking_user: user(2) });
                if own_request {
                    t.links.insert(user(2), StakingLink::Requested { staking_user: user(7) });
                }
                assert_eq!(text(t.confirm(&LINK)), None);
                assert_eq!(t.links.get(&user(1)), Some(&StakingLink::TradingUser { staking_user: user(2) }));
                assert_eq!(t.links.get(&user(2)), Some(&StakingLink::StakingUser { trading_user: user(1) }));
                assert_eq!(t.links.len(), usize::from(rows) + 2);
            }
        }
    }
}
