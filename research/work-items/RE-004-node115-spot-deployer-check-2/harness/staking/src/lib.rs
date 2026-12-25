//! Validator set, kept in its own crate because the node calls this test (0x36c8430) across a crate boundary.
pub type User = [u8; 20];

pub struct Staking {
    pub signers: Vec<User>,
}

impl Staking {
    #[inline(never)]
    pub fn is_active_validator(&self, user: &User) -> bool {
        self.signers.iter().any(|signer| signer == user)
    }
}
