use std::sync::LazyLock;

/// tmp_path reads the String at +24.
pub struct StaticConfig {
    pub home_dir: String,
    pub cham_dir: String,
    pub tmp_dir: String,
    pub flags: u64,
}

pub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(|| {
    let mut a = std::env::args();
    StaticConfig {
        home_dir: a.next().unwrap(),
        cham_dir: a.next().unwrap(),
        tmp_dir: a.next().unwrap(),
        flags: a.count() as u64,
    }
});
