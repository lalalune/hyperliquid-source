#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<Option<bool>> {
    model::optional(path)
}
