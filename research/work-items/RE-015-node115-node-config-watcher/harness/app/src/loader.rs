pub trait Loadable: Sized {
    fn parse(s: String, tag: u64) -> anyhow::Result<Self>;
}

pub struct NodeConfig {
    pub ips: Vec<u32>,
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

impl Loadable for NodeConfig {
    fn parse(s: String, tag: u64) -> anyhow::Result<Self> {
        let n = s.len() as u64 + tag;
        if n == 3 { anyhow::bail!("bad") }
        Ok(NodeConfig { ips: vec![n as u32], a: n, b: n + 1, c: n + 2, d: n + 3 })
    }
}

#[inline(never)]
pub(crate) fn load<T: Loadable>(path: &str, tag: u64) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    T::parse(s, tag)
}

