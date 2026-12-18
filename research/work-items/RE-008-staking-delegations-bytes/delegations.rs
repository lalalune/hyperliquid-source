type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;

pub fn all() {
    std::hint::black_box(Delegations::deserialize::<&'static mut Reader> as fn(_) -> _);
}
