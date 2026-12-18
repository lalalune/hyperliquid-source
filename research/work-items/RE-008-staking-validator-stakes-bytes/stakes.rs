#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub Address);
#[derive(De)]
pub struct Stake {
    pub e: Wei,
    pub t: Wei,
}
#[derive(De)]
pub struct CValidatorStakes {
    pub max_n_validators: Option<usize>,
    pub validator_to_stake: L1Map<CValidator, Stake>,
    #[serde(default)]
    pub hv: std::collections::BTreeSet<CValidator>,
}
pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
pub fn all() {
    std::hint::black_box(CValidatorStakes::deserialize::<&'static mut Reader> as fn(_) -> _);
}
