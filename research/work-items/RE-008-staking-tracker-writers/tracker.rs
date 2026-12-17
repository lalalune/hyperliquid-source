#[derive(Serialize)]
pub struct Round(pub u64);
#[derive(Serialize)]
pub struct NRounds(pub u64);
#[derive(Serialize)]
pub struct EpochValues {
    pub initial_round: Round,
    pub round_to_val: L1Map<Round, CValidatorStakes>,
}
#[derive(Serialize)]
pub struct EpochTracker {
    pub epoch_values: EpochValues,
    pub current: CValidatorStakes,
    pub period: NRounds,
    pub n_keep: usize,
    pub current_round: Round,
}
