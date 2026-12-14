#![forbid(unsafe_code)]

use std::fmt;

pub enum CoreHome {
    Default,
    Custom(String),
}

impl fmt::Display for CoreHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Custom(path) => write!(f, "{path}"),
            Self::Default => write!(
                f,
                "{}/hyperliquid_data/db_hub",
                global_constants::STATIC_CONFIG.cham_dir
            ),
        }
    }
}
