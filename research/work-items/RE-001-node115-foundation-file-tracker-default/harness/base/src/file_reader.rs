//! Stand-ins for the read-then-decode loader (node 0x50dbcb0, called directly) and the writer
//! (node 0x50df110, called directly). Neither is rebuilt here.
pub trait Loadable: Sized {
    fn parse(s: String, tag: u64) -> anyhow::Result<Self>;
}

#[inline(never)]
pub(crate) fn read_from_file<T: Loadable>(path: &str, tag: u64) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    T::parse(s, tag)
}

#[inline(never)]
pub(crate) fn write_to_file(value: &crate::file_mod_time_tracker::IpConfig, path: &str, tag: u64) -> anyhow::Result<()> {
    std::hint::black_box((value, tag));
    std::fs::write(path, b"{}")?;
    Ok(())
}
