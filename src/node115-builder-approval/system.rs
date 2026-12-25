use node115_builder_approval::{approve, Address, Status, Users};

/// Normal rejections after the system handler's preflight checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemError {
    /// The handler preserves the rejected word alongside status 0x154.
    InvalidNumber(u64),
    InsufficientBuilderBalance,
    TooMany,
}

impl SystemError {
    pub const fn status(self) -> u16 {
        match self {
            Self::InvalidNumber(_) => 0x154,
            Self::InsufficientBuilderBalance => 0x138,
            Self::TooMany => Status::TooMany as u16,
        }
    }
}

/// Apply the decoded system payload prefix after preflight (0x552128d).
/// The prefix starts eight bytes into the action object, not at the wire tag.
/// Supply the first root's signed summary for the builder. A missing root
/// panics only when the shared gate actually needs a summary.
pub fn approve_system(
    users: &mut Users,
    user: Address,
    payload: &[u8; 28],
    first_root: Option<impl FnOnce(&Address) -> i64>,
) -> Result<(), SystemError> {
    let fee = u64::from_le_bytes(payload[..8].try_into().unwrap());
    if fee >= 0x0ccc_cccc_cccc_cccc {
        return Err(SystemError::InvalidNumber(fee));
    }
    let builder = payload[8..].try_into().unwrap();
    if fee != 0 {
        let summary = first_root.expect("missing first root for builder approval");
        if summary(&builder) < 100_000_000 {
            return Err(SystemError::InsufficientBuilderBalance);
        }
    }
    match approve(users, user, builder, fee) {
        Status::Accepted => Ok(()),
        Status::TooMany => Err(SystemError::TooMany),
    }
}
