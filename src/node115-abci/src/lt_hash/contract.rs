//! Logical bytecode inputs to the node #115 contract checkpoint accumulator.
use super::LtHashes;

/// An analyzed code object can carry bytes beyond its original length.
/// Both the native comparison and the hash element use the original prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractCode<'a>(&'a [u8]);

impl<'a> ContractCode<'a> {
    pub fn from_backing(backing: &'a [u8], original_len: usize) -> Option<Self> {
        backing.get(..original_len).map(Self)
    }

    fn element(self, key: &[u8; 32]) -> Vec<u8> {
        [key.as_slice(), self.0].concat()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractWrite {
    Unchanged,
    Store,
}

impl LtHashes {
    /// Apply the ordinary present/absent contract lookup to the checkpoint lane.
    /// The caller performs the selected store separately.
    pub fn update_contract_code(
        &mut self,
        key: &[u8; 32],
        old: Option<ContractCode<'_>>,
        new: ContractCode<'_>,
    ) -> ContractWrite {
        if old == Some(new) {
            return ContractWrite::Unchanged;
        }
        let old_bytes = old.map(|code| code.element(key));
        self.contracts_hash
            .replace(old_bytes.as_deref(), &new.element(key));
        ContractWrite::Store
    }
}
