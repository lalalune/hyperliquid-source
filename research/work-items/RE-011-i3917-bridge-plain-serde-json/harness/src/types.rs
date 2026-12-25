pub use base::{Address, H160, H256};
use serde::{Serialize, Serializer};

#[derive(Serialize)]
pub struct DepositVote { pub user: Address, pub usd: u64 }
#[derive(Serialize)]
pub struct WithdrawalVote { pub destination: Address, pub usd: u64 }

#[derive(Serialize)]
pub struct Tracker<T> { pub current: Vec<(Address, T)>, pub finished: Option<T> }
pub type Deposits = Tracker<DepositVote>;
pub type Withdrawals = Tracker<WithdrawalVote>;

/// A number written through Display, so through collect_str (#115: write_str of its adapter at 0x467f8c0).
/// The feature no_shown takes this user away and is the control.
pub struct Shown(pub u64);
impl Serialize for Shown {
    #[cfg(not(feature = "no_shown"))]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> { serializer.collect_str(&self.0) }
    #[cfg(feature = "no_shown")]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> { serializer.serialize_u64(self.0) }
}
