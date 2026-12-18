#[inline(never)]
#[track_caller]
pub fn optional<T: DeserializeOwned>(path: &str) -> anyhow::Result<Option<T>> {
    Ok(if is_file(path) {
        Some(read_from_file(path)?)
    } else {
        None
    })
}
#[inline(never)]
fn decode_value<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<T, D::Error> {
    T::deserialize(decoder)
}
