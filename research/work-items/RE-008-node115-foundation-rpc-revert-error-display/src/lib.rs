//! Clean-room probe for target 0x5bd84e0..0x5bd866a: Display of the z_forks/reth-rpc-eth-types revert
//! error, the transparent payload of the validation error whose Display is 0x5bd8880 (GOT slot 0x64ec268).
//! Message, prefix and callees decoded from the target (see offline.log); the body follows reth.
use alloy_primitives::Bytes;
use alloy_sol_types::{ContractError, GenericRevertReason, RevertReason};
use std::fmt;

#[derive(Debug, Clone)]
pub struct RevertError {
    pub output: Option<Bytes>,
}

impl fmt::Display for RevertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("execution reverted")?;
        if let Some(reason) = self.output.as_ref().and_then(|out| GenericRevertReason::decode(out)) {
            let error = reason.to_string();
            let mut error = error.as_str();
            if matches!(reason, RevertReason::ContractError(ContractError::Revert(_))) {
                error = error.trim_start_matches("revert: ");
            }
            write!(f, ": {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for RevertError {}
