#[derive(De)]
pub struct ValidatorState {
    pub delegations: L1Map<Address, u64>,
    pub hot_user: Address,
    pub cold_user: Address,
}

#[derive(De, Default)]
pub struct Time(chrono::NaiveDateTime);

#[derive(De, Default)]
pub struct Start(Time);

#[derive(De)]
pub struct EpochState {
    pub validator_states: L1Map<Hash32, ValidatorState>,
    #[serde(default)]
    pub start_time: Start,
}

type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;

pub fn all() {
    std::hint::black_box(EpochState::deserialize::<&'static mut Reader> as fn(_) -> _);
}
