use permissions::{Hip3DeployActionVariant, L1Map, User};

struct HaltSchema {
    grants: L1Map<Hip3DeployActionVariant, BTreeSet<User>>,
    deployer: [u8; 20],
}

impl HaltSchema {
    fn permits_halt(&self, caller: &[u8; 20], selector: u8) -> bool {
        assert_eq!(selector, 12);
        permissions::subdep_contains(
            &self.grants,
            &User(*caller),
            Hip3DeployActionVariant::HaltTrading,
        )
    }
}
