
/// The eight sub-deployer actions of a HIP-3 star, named as in #115's variant field visitor (0x444db70, 0x444d250).
#[derive(De, Clone, Copy)] #[serde(rename_all = "camelCase")] pub enum Hip3StarSubDeployerVariant {
    ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
/// Reads one such action from MessagePack.
pub fn run_hip3_star(b: &[u8]) { use_it::<Hip3StarSubDeployerVariant>(b); }
/// Reads a quorum status over a global vote, as the vote tracker of #115 keeps it (0x3669b70 names VoteGlobalAction).
pub fn run_quorum_vote(b: &[u8]) { use_it::<QuorumStatus<VoteGlobalAction>>(b); }
