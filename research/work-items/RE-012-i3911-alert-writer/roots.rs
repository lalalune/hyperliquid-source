// Extra users of the serializers to separate shared calls during ThinLTO.
// Only the AlertConfig specialization is attributed to the IP limiter.
#[derive(Serialize)]
pub struct Sample {
    first: u64,
    second: String,
    third: Vec<u64>,
    fourth: std::collections::BTreeMap<String, u64>,
}

#[inline(never)]
pub fn named(v: &Sample) -> Vec<u8> {
    rmp_serde::to_vec_named(v).unwrap()
}

pub fn pretty(
    v: &AlertConfig,
    s: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
