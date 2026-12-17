#![no_std]
#![forbid(unsafe_code)]
//! Fee scaling and unscaled fill settlement for node #115.

// Keep the independently compiled scaler intact for its sealed evidence.
#[path = "lib.rs"]
#[allow(unused_attributes)]
mod scaling;
pub use scaling::*;

/// Resolve a six-word value in the context's user ledger, then by key.
/// A stop models the lookup frontier, without assuming a native error ABI.
pub trait PrimaryLedger {
    type Stop;
    fn primary_cell(
        &mut self,
        context: u64,
        user: &[u8; 20],
        key: u64,
    ) -> Result<&mut [u64; 6], Self::Stop>;
}

impl FillCall<'_> {
    /// Apply the unscaled fill argument through the primary stores only.
    /// An interrupted diagnostic leaves its destination unchanged. The
    /// recipient lookup may move storage or resolve to the payer itself.
    pub fn apply_primary<L: PrimaryLedger>(
        &self,
        ledger: &mut L,
        mut report: impl FnMut(PrimaryDiagnostic) -> Result<(), L::Stop>,
    ) -> Result<(), L::Stop> {
        use PrimaryDiagnostic::*;
        let fill = &self.distribution;
        let payer = ledger.primary_cell(self.context, self.user, self.key)?;
        let mut checked = |result: Option<u64>, diagnostic, clamp| match result {
            Some(value) => Ok(value),
            None => report(diagnostic).map(|()| clamp),
        };
        payer[5] = checked(payer[5].checked_add(fill.protocol), ProtocolAdd, u64::MAX)?;
        let Some((amount, ref user)) = fill.primary else {
            return Ok(());
        };
        let after_rebate = checked(fill.gross.checked_sub(fill.rebate), RebateSubtract, 0)?;
        let net = checked(after_rebate.checked_sub(fill.protocol), ProtocolSubtract, 0)?;
        payer[4] = checked(payer[4].checked_add(net), NetAdd, u64::MAX)?;
        payer[3] = checked(payer[3].checked_add(amount), PaidAdd, u64::MAX)?;
        // Even a zero primary amount reaches the second lookup.
        let recipient = ledger.primary_cell(self.context, user, self.key)?;
        recipient[1] = checked(recipient[1].checked_add(amount), CreditAdd, u64::MAX)?;
        Ok(())
    }
}
