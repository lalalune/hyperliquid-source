pub use maps::{Address, Map, Vault};
#[repr(C)]
pub struct Chain { pub pad3: [u8; 0x1588], pub vaults: Map<Address, Vault>, pub pad4: [u8; 0x480], pub proposals: Map<[u8; 32], Proposal> }
#[repr(C)]
pub struct Proposal { pub head: [u64; 6], pub votes: Map<Address, Vote>, pub tail: [u64; 6] }
#[derive(Clone, Copy)]
pub struct Vote { pub amount: u64, pub kind: bool }
#[repr(C)]
pub struct VoteRow { pub id: [u8; 32], pub amount: u64, pub kind: bool }
pub type VaultRow = (String, Address);
impl Chain {
    #[inline(always)]
    pub fn vaults_led_by(&self, user: &Address) -> Vec<VaultRow> {
        self.vaults.iter().filter_map(|(address, vault)| if vault.leader == *user && !vault.closed { Some((vault.name.clone(), *address)) } else { None }).collect()
    }
    #[inline(always)]
    pub fn votes_of(&self, user: &Address) -> Vec<VoteRow> {
        self.proposals.iter().filter_map(|(id, proposal)| proposal.votes.get(user).map(|vote| VoteRow { id: *id, kind: vote.kind, amount: vote.amount })).collect()
    }
}
