/// vendored-crates-p16 probe: the SpotClearinghouse user_states sequence (user, spot UserState) of #115.
#[derive(Ser, PartialEq)] pub struct SpotUserStates { pub user_states: exch::SeqMap<User, book::SpotUserState> }
/// Build device: takes the address of ScaledAndRawVlm::serialize for the two Vec<u8> serializers, so ThinLTO does not promote its
/// arguments. In #115 the callee 0x4d77290 takes &self and has three callers (PerpUserState, SpotUserState, a tuple writer).
fn pin_ser<T: serde::Serialize + 'static, W: std::io::Write + 'static, C: rmp_serde::config::SerializerConfig + 'static>() {
    std::hint::black_box(<T as serde::Serialize>::serialize::<&'static mut rmp_serde::Serializer<W, C>> as fn(&T, &'static mut rmp_serde::Serializer<W, C>) -> Result<(), rmp_serde::encode::Error>);
}
