// Signer collector shared by the two layout probes. The map starts at
// offset zero in the input view even when it is part of a larger certificate.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator(Address);
pub type Stakes = L1Map<Validator, u64>;

#[inline]
fn member(stakes: &Stakes, address: Address) -> bool {
    stakes.contains_key(&Validator(address))
}

#[inline(never)]
#[no_mangle]
pub fn collect_signers(stakes: &Stakes, qc: &Qc) -> Result<BTreeSet<Address>, ConsensusError> {
    if let Some(k) = qc.signatures.keys().find(|k| !member(stakes, **k)) {
        return Err(ConsensusError::UnknownValidator(*k));
    }
    Ok(qc.signatures.keys().copied().collect())
}
