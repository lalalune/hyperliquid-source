use crate::types::*;

impl Clearinghouse {
    pub fn has_user(&self, user: Address) -> bool {
        self.user_states.contains_key(&user)
    }
}

impl<A> Exchange<A> {
    pub fn spot_has_user(&self, user: Address) -> bool {
        self.spot_users.contains_key(&user)
    }

    #[inline(never)]
    pub fn user_known(&self, user: &Address) -> bool {
        self.clearinghouses.iter().any(|ch| ch.has_user(*user)) || self.spot_has_user(*user)
    }

}
