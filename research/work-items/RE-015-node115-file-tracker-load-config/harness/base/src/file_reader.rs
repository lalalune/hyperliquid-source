//! Stand-in for the read-then-decode loader (node 0x50dbcb0, called directly). Not rebuilt here.
pub trait Loadable: Sized {
    fn parse(s: String, tag: u64) -> anyhow::Result<Self>;
}

#[inline(never)]
pub(crate) fn read_from_file<T: Loadable>(path: &str, tag: u64) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    T::parse(s, tag)
}
