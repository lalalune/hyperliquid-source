//! Stand-ins for the pool error (target Display 0x5bd8670, GOT slot 0x64ec260) and the
//! transaction validation error (0x5bd8880, GOT slot 0x64ec258). Only placement matters:
//! both sit at +0x10 of the outer error, so they are 16-aligned (they carry u128 fees).
use std::fmt;
#[derive(Debug)]
pub enum RpcInvalidTransactionError {
    FeeCapTooLow,
    PriorityFee(u128),
    Other(u128, u64),
}
impl fmt::Display for RpcInvalidTransactionError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::FeeCapTooLow => f.write_str("max fee per gas less than block base fee"),
            Self::PriorityFee(v) => write!(f, "priority fee {v}"),
            Self::Other(a, b) => write!(f, "{a} {b}"),
        }
    }
}
impl std::error::Error for RpcInvalidTransactionError {}
#[derive(Debug)]
pub enum RpcPoolError {
    AlreadyKnown,
    Invalid(RpcInvalidTransactionError),
}
impl fmt::Display for RpcPoolError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::AlreadyKnown => f.write_str("already known"),
            Self::Invalid(e) => fmt::Display::fmt(e, f),
        }
    }
}
impl std::error::Error for RpcPoolError {}
