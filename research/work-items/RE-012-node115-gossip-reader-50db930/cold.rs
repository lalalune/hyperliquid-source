use serde::Deserialize;
#[derive(Debug, Deserialize)]
pub struct ColdQuorum {
    first: Vec<[u64; 9]>,
    second: Vec<[u64; 9]>,
    rest: [u64; 4],
}
#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<Option<ColdQuorum>> {
    model::optional(path)
}
