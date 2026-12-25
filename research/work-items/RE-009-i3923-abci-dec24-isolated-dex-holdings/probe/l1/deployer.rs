use crate::{Deployer, User};

impl Deployer {
    /// Takes the key by value and in a module of its own: #115 copies it before comparing.
    pub fn is(&self, user: User) -> bool {
        self.user == user
    }
}
