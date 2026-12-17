//! Clean-room model of the borrow/lend error that the action-wire error Display formats. The variant order is the
//! tag order of the jump table at 0x7c639c, the messages are the .rodata strings; the names are ours.
use core::fmt;
use units::Usd;

/// The minimum supply in USD, built on the stack (not a promoted constant) as in the target.
pub fn min_supply_usd() -> Usd {
    Usd(1.0)
}

pub enum BorrowLendError {
    InvalidToken,
    InsufficientCollateral,
    InsufficientBalance,
    ExceededCap,
    UtilizationLimit,
    OnlySupplying,
    OnlyBorrowable,
    MinimumSupply,
    InsufficientSpotBalance,
    TooManyOperations,
    OperationNotAllowed,
    InvalidIndex,
}

impl fmt::Display for BorrowLendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToken => f.write_str("Invalid token"),
            Self::InsufficientCollateral => f.write_str("Insufficient collateral for operation"),
            Self::InsufficientBalance => f.write_str("Insufficient balance"),
            Self::ExceededCap => f.write_str("Exceeded cap for asset"),
            Self::UtilizationLimit => f.write_str("Utilization limit reached for asset"),
            Self::OnlySupplying => f.write_str("Only supplying is enabled"),
            Self::OnlyBorrowable => f.write_str("Only borrowable tokens can be supplied"),
            Self::MinimumSupply => write!(f, "Minimum amount supplied is ${}", min_supply_usd()),
            Self::InsufficientSpotBalance => f.write_str("Insufficient spot balance for operation"),
            Self::TooManyOperations => f.write_str("Too many operations"),
            Self::OperationNotAllowed => f.write_str("Operation not allowed"),
            Self::InvalidIndex => f.write_str("Invalid index"),
        }
    }
}
