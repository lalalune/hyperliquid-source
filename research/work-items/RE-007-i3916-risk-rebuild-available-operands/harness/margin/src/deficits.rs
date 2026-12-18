use crate::oracle::Oracle;
use crate::qty::Signed;
use crate::state::{Deficit, UserState};
use book::{Requirement, Store};

/// Notes a negative value.
fn note(deficits: &mut Vec<Deficit>, user: &[u8; 20], asset: Option<u64>, value: Signed) {
    if value.0 < 0 {
        let user = *user;
        deficits.push(Deficit { asset, value, user });
    }
}

impl UserState {
    /// What the cross account and each isolated position lack.
    #[inline(never)]
    pub fn deficits(
        &self,
        user: &[u8; 20],
        requirement: Requirement,
        cap: u8,
        oracle: &Oracle,
        store: &Store,
    ) -> Vec<Deficit> {
        let mut deficits = Vec::new();
        let value = self.cross_available(requirement, cap, oracle, store);
        note(&mut deficits, user, None, value);
        for (asset, position) in self.positions.iter() {
            if !{ position.leverage }.is_cross() {
                let asset = Some(*asset);
                let value = self.available(asset, requirement, cap, oracle, store);
                note(&mut deficits, user, asset, value);
            }
        }
        deficits
    }
}
