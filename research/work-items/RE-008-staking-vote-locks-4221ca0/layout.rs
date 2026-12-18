pub struct Delegations(
    pub(crate) L1Map<Address, L1Map<Address, Delegation>>,
    // Unobserved remainder of the original 64-byte member.
    pub(crate) [u64; 4],
);

pub(crate) struct Delegation {
    pub(crate) wei: u64,
    pub(crate) locked_until: Moment,
}
