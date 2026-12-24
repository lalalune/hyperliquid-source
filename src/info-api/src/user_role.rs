//! Fresh userRole selection on one consistent state view (#115, 0x2b7cdb0).
use crate::response::extended::UserRoleReply;

type Address = [u8; 20];

/// Reverse indexes and membership operations on a single snapshot.
/// A missing index must not be represented as an empty index.
pub trait RoleState {
    fn agent_owner(&self, key: &Address) -> Option<Address>;
    fn contains_vault(&self, key: &Address) -> bool;
    fn sub_account_master(&self, key: &Address) -> Option<Address>;
    /// Membership of the independent ust map, regardless of balance.
    fn contains_user(&self, key: &Address) -> bool;
}

/// Query only as far as the first match. The two payload variants
/// return the mapped address, never the queried key by default.
pub fn fresh_role(state: &impl RoleState, key: &Address) -> UserRoleReply {
    if let Some(user) = state.agent_owner(key) {
        UserRoleReply::Agent { user }
    } else if state.contains_vault(key) {
        UserRoleReply::Vault
    } else if let Some(master) = state.sub_account_master(key) {
        UserRoleReply::SubAccount { master }
    } else if state.contains_user(key) {
        UserRoleReply::User
    } else {
        UserRoleReply::Missing
    }
}
