
#[inline(never)]
fn buffered_profiles() {
    use serde::__private229::de::ContentDeserializer;
    use std::hint::black_box;
    black_box(CValidatorAction::deserialize::<ContentDeserializer<serde_json::Error>> as fn(_) -> _);
    black_box(CValidatorAction::deserialize::<ContentDeserializer<rmp_serde::decode::Error>> as fn(_) -> _);
    black_box(CValidatorProfile::deserialize::<ContentDeserializer<serde_json::Error>> as fn(_) -> _);
    black_box(CValidatorProfile::deserialize::<ContentDeserializer<rmp_serde::decode::Error>> as fn(_) -> _);
    black_box(CSigner::deserialize::<ContentDeserializer<serde_json::Error>> as fn(_) -> _);
    black_box(CSigner::deserialize::<ContentDeserializer<rmp_serde::decode::Error>> as fn(_) -> _);
    black_box(Address::deserialize::<ContentDeserializer<serde_json::Error>> as fn(_) -> _);
    black_box(Address::deserialize::<ContentDeserializer<rmp_serde::decode::Error>> as fn(_) -> _);
}
