#[derive(De)]
pub struct Time(chrono::NaiveDateTime);
#[derive(De, Clone, Copy)]
pub struct VoteWeight(pub u64);
#[derive(De)]
#[serde(rename_all = "snake_case")]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}
#[derive(De)]
#[serde(rename_all = "snake_case")]
pub enum ProposalCategory {
    Constitutional,
    Electoral,
    Ecosystem,
    Accelerated,
}
#[derive(De)]
pub struct Vote {
    pub choice: VoteChoice,
    pub weight: VoteWeight,
}
#[derive(De)]
pub struct Proposal {
    pub title: String,
    pub description: String,
    pub end: Time,
    pub votes: L1Map<User, Vote>,
    pub proposer: User,
    pub quorum: VoteWeight,
    pub category: ProposalCategory,
}
pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
pub fn all() {
    std::hint::black_box(Proposal::deserialize::<&'static mut Reader> as fn(_) -> _);
}
