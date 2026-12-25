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

#[repr(C)]
pub struct GlobalHome {
    pub prefix: [u8; 0x18],
    pub home: String,
    pub tail: [u8; 0x20],
}

pub static GLOBAL_HOME: LazyLock<GlobalHome> = LazyLock::new(|| {
    if std::hint::black_box(false) {
        panic!("init");
    }
    GlobalHome {
        prefix: [0; 0x18],
        home: std::env::var("HOME").unwrap_or_default(),
        tail: [0; 0x20],
    }
});

pub enum CoreHome {
    Default,
    Custom(String),
}

impl core::fmt::Display for CoreHome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Default => write!(f, "{}/hyperliquid_data/db_hub", GLOBAL_HOME.home),
            Self::Custom(s) => write!(f, "{s}"),
        }
    }
}
