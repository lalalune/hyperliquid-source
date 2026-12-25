//! What the reporter remembers of one account.
use crate::account::{Amount, Margin, Position};

#[derive(Clone)]
pub struct State {
    pub margin: Margin,
    pub cross_margin: Margin,
    pub cross_maintenance: Amount,
    pub withdrawable: Amount,
    pub positions: Vec<Position>,
    pub time: u64,
}

/// `time` takes no part.
impl PartialEq for State {
    fn eq(&self, other: &Self) -> bool {
        (&self.margin, &self.cross_margin, &self.cross_maintenance, &self.withdrawable, &self.positions)
            == (&other.margin, &other.cross_margin, &other.cross_maintenance, &other.withdrawable, &other.positions)
    }
}
