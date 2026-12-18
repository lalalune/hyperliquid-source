#[inline(never)]
#[track_caller]
pub fn optional<T: DeserializeOwned>(path: &str) -> anyhow::Result<Option<T>> {
    Ok(if is_file(path) {
        Some(read_from_file(path)?)
    } else {
        None
    })
}
