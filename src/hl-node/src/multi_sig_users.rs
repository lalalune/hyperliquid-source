//! `multi_sig_tracker` (slot 35, `+0x4018` of the state) and
//! `convertToMultiSigUser` (`0x2c77bb0`, packet RE-010-i11358-multi-sig-users).
//!
//! An account in the tracker needs signatures of a share of its members. Here it
//! can only be made and undone. Its own key cannot sign for it any more
//! (`0x124` in `0x5921e20`), and a `multiSig` for it refuses the block.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::multisig_signers::MultiSigSigners;
use action_wire::Address;
use node115_abci::state::state_maps::UserMap;
use node115_abci::state::state_trackers::MultiSigSigners as StateSigners;

use crate::ledgers::{put, take};

/// `0x2c08f00` checks the length of the text against 1,000 bytes.
const MAX_TEXT: usize = 1000;
pub(crate) const TAG_TOO_LONG: u16 = 0x158;
/// The text is not JSON of `MultiSigSigners` or `null` (`0x2c09305`).
pub(crate) const TAG_NOT_SIGNERS: u16 = 0xc2;
/// The account is unknown, or not in the tracker when it is undone.
pub(crate) const TAG_UNKNOWN_USER: u16 = 0x127;
/// A member is unknown (`0x2c78567`).
pub(crate) const TAG_UNKNOWN_MEMBER: u16 = 0x128;
/// A member is a vault or a sub-account (`0x2c78496`).
pub(crate) const TAG_VAULT_OR_SUB_ACCOUNT: u16 = 0x129;
/// The account is its own member (`0x2c785c8`).
pub(crate) const TAG_OWN_MEMBER: u16 = 0x12a;
/// A threshold of 0 or above the number of members (`0x3bf1764`).
pub(crate) const TAG_THRESHOLD: u16 = 0x122;
/// More than 10 members (`0x3bf176d`).
pub(crate) const TAG_TOO_MANY: u16 = 0x126;
const MAX_MEMBERS: usize = 10;

/// The members of an account and how many of them have to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signers {
    pub members: BTreeSet<Address>,
    pub threshold: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiSigUsers(pub(crate) BTreeMap<Address, Signers>);

/// The text of the action, read as `0x2c08f00` does.
pub(crate) fn parse(signers: &str) -> Result<Option<MultiSigSigners>, u16> {
    if signers.len() > MAX_TEXT {
        return Err(TAG_TOO_LONG);
    }
    serde_json::from_str(signers).map_err(|_| TAG_NOT_SIGNERS)
}

impl MultiSigUsers {
    pub fn contains(&self, user: &Address) -> bool {
        self.0.contains_key(user)
    }

    pub fn get(&self, user: &Address) -> Option<&Signers> {
        self.0.get(user)
    }

    /// `0x2c77bb0` for `user`. `known` holds for an account of a perpetual DEX or
    /// of spot, and `excluded` for a vault or a sub-account.
    pub(crate) fn convert(
        &mut self,
        user: Address,
        request: Option<MultiSigSigners>,
        known: impl Fn(&Address) -> bool,
        excluded: impl Fn(&Address) -> bool,
    ) -> Result<(), u16> {
        if !known(&user) {
            return Err(TAG_UNKNOWN_USER);
        }
        let Some(MultiSigSigners { authorized_users: members, threshold }) = request else {
            // `0x3bf12b0`.
            return self.0.remove(&user).map(drop).ok_or(TAG_UNKNOWN_USER);
        };
        // In the order of the set.
        for member in &members {
            if !known(member) {
                return Err(TAG_UNKNOWN_MEMBER);
            }
            if excluded(member) {
                return Err(TAG_VAULT_OR_SUB_ACCOUNT);
            }
            if *member == user {
                return Err(TAG_OWN_MEMBER);
            }
        }
        // `0x3bf1740`. A second conversion replaces the first.
        if threshold == 0 || threshold > members.len() as u64 {
            return Err(TAG_THRESHOLD);
        }
        if members.len() > MAX_MEMBERS {
            return Err(TAG_TOO_MANY);
        }
        self.0.insert(user, Signers { members, threshold });
        Ok(())
    }

    /// Field 35 of a #115 state file, as #115 reads it
    /// (`RE-012-i11358-state-file-trackers`,
    /// `RE-012-i11358-state-file-multi-sig-tracker`). That reader checks neither
    /// the threshold nor the member count, so neither is checked here.
    pub fn from_state(users: UserMap<StateSigners>) -> Self {
        Self(
            users
                .into_iter()
                .map(|(user, s)| {
                    let members = s.authorized_users.into_iter().map(|m| m.0).collect();
                    (user.0, Signers { members, threshold: s.threshold })
                })
                .collect(),
        )
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let rows = self.0.iter().map(|(user, s)| (*user, (s.members.iter().copied().collect(), s.threshold)));
        let mut out = Vec::new();
        put(&mut out, rows.collect::<Vec<(Address, (Vec<Address>, u64))>>());
        out
    }

    /// Ledgers check that the bytes are canonical, which rules out repeated and
    /// unsorted rows.
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let mut out = Self::default();
        for (user, (members, threshold)) in take::<Vec<(Address, (Vec<Address>, u64))>>(input)? {
            let members: BTreeSet<_> = members.into_iter().collect();
            if threshold == 0 || threshold > members.len() as u64 || members.len() > MAX_MEMBERS {
                return Err("a multi-sig user that #115 would refuse".into());
            }
            out.0.insert(user, Signers { members, threshold });
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(crate) fn of(users: impl Iterator<Item = Address>) -> Self {
        Self(users.map(|user| (user, Signers { members: [user].into(), threshold: 1 })).collect())
    }

    #[cfg(test)]
    pub(crate) fn sample() -> Self {
        let members = [[0x31; 20], [0x32; 20]].into();
        Self([([0x30; 20], Signers { members, threshold: 2 })].into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: Address = [1; 20];
    const VAULT: Address = [8; 20];
    const UNKNOWN: Address = [9; 20];

    fn signers(members: &[Address], threshold: u64) -> Option<MultiSigSigners> {
        Some(MultiSigSigners { authorized_users: members.iter().copied().collect(), threshold })
    }

    fn convert(users: &mut MultiSigUsers, request: Option<MultiSigSigners>) -> Result<(), u16> {
        users.convert(USER, request, |a| *a != UNKNOWN, |a| *a == VAULT)
    }

    #[test]
    fn the_checks_come_in_the_order_of_the_target() {
        let mut users = MultiSigUsers::default();
        let members: Vec<Address> = (0x10..=0x1a).map(|i| [i; 20]).collect();
        // The account first, then each member in order, then the threshold and the size.
        assert_eq!(users.convert(UNKNOWN, signers(&[UNKNOWN], 0), |a| *a != UNKNOWN, |_| false), Err(0x127));
        assert_eq!(convert(&mut users, None), Err(0x127));
        assert_eq!(convert(&mut users, signers(&[[2; 20], UNKNOWN], 0)), Err(0x128));
        // Members in the order of their addresses: 1, 8, 9.
        assert_eq!(convert(&mut users, signers(&[UNKNOWN, VAULT], 0)), Err(0x129));
        assert_eq!(convert(&mut users, signers(&[UNKNOWN, VAULT, USER], 0)), Err(0x12a));
        assert_eq!(convert(&mut users, signers(&[], 1)), Err(0x122));
        assert_eq!(convert(&mut users, signers(&members[..2], 0)), Err(0x122));
        assert_eq!(convert(&mut users, signers(&members[..2], 3)), Err(0x122));
        assert_eq!(convert(&mut users, signers(&members, 1)), Err(0x126));
        assert_eq!(users, MultiSigUsers::default());
        // Ten members, all of them needed.
        assert_eq!(convert(&mut users, signers(&members[..10], 10)), Ok(()));
        assert_eq!(users.get(&USER).map(|s| (s.members.len(), s.threshold)), Some((10, 10)));
        assert_eq!(convert(&mut users, signers(&members[..1], 1)), Ok(()));
        assert_eq!(users.get(&USER).map(|s| s.members.len()), Some(1));
        assert_eq!(convert(&mut users, None), Ok(()));
        assert!(!users.contains(&USER));
    }

    #[test]
    fn the_text_is_json_of_the_signers_or_null() {
        let user = "0x0101010101010101010101010101010101010101";
        let text = format!(r#"{{"authorizedUsers":["{user}"],"threshold":1}}"#);
        assert_eq!(parse(&text), Ok(signers(&[USER], 1)));
        assert_eq!(parse("null"), Ok(None));
        assert_eq!(parse("{}"), Err(0xc2));
        assert_eq!(parse(&format!("{text:<1000}")), Ok(signers(&[USER], 1)));
        assert_eq!(parse(&format!("{text:<1001}")), Err(0x158));
    }

    #[test]
    fn rows_survive_encoding_and_refused_ones_do_not_decode() {
        let users = MultiSigUsers::sample();
        let bytes = users.encode();
        assert_eq!(MultiSigUsers::decode(&mut &bytes[..]), Ok(users));
        let mut bad = MultiSigUsers::sample();
        bad.0.get_mut(&[0x30; 20]).unwrap().threshold = 3;
        assert!(MultiSigUsers::decode(&mut &bad.encode()[..]).is_err());
    }
}
