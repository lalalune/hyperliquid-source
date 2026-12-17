use std::{collections::BTreeMap, net::Ipv4Addr, sync::LazyLock};
#[repr(C)]
pub struct Settings {
    before: [u64; 50],
    pub hosts: BTreeMap<String, Ipv4Addr>,
    after: [u64; 3],
}
pub static SETTINGS: LazyLock<Settings> = LazyLock::new(|| {
    std::hint::black_box(Settings {
        before: [0; 50],
        hosts: BTreeMap::new(),
        after: [0; 3],
    })
});
