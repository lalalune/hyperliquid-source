#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub Address);

#[derive(De)]
pub struct L1VoteStakes {
    pub vas: L1Map<CValidator, Wei>,
    pub qsf: f64,
}

pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
pub fn all() {
    std::hint::black_box(L1VoteStakes::deserialize::<&'static mut Reader> as fn(_) -> _);
}
