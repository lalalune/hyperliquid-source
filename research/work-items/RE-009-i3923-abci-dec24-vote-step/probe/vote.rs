//! The validator L1 vote, after RE-005-node115-vote-action-clone-two-units.
#[derive(Clone)]
pub struct Address(pub [u8; 20]);

/// Drop glue the compiler cannot see through, as in the node.
pub struct Opaque(String);
unsafe extern "Rust" { safe fn far_drop_opaque(o: &mut Opaque); }
impl Drop for Opaque { fn drop(&mut self) { far_drop_opaque(self) } }

/// Stand-in with the same tags: one variant that starts with a text and twelve others.
pub enum OutcomeDeployOperation {
    Data(String, [u64; 19]),
    V0(Vec<String>), V1(Vec<Vec<String>>), V2(Box<String>), V3(Vec<Box<String>>), V4(String, String, String), V5(String, Vec<String>),
    V6(String), V7(String), V8(String), V9(String), V10(String), V11(String), V12(Opaque),
}
impl Clone for OutcomeDeployOperation {
    #[inline]
    fn clone(&self) -> Self {
        crate::outside::clone_operation(self)
    }
}

#[derive(Clone)]
pub enum ValidatorL1VoteAction {
    D(String),
    Q(Address, bool),
    C(String, Address),
    P(String, bool),
    G(String, bool),
    O(OutcomeDeployOperation),
    E { token: u64, staker: Address, treasury: Address, evm: Address, contract: Address },
}
