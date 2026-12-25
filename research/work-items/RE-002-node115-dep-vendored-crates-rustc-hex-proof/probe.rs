// Force the published crates' generic boundary into a downstream object.
#[no_mangle]
pub fn erase(error: rustc_hex::FromHexError) -> anyhow::Error {
    anyhow::Error::new(error)
}
