//! Clean-room model of node #115 node/src/gossip_config.rs:113 fallback (0x5644c40). MIT.
use std::sync::{Arc, LazyLock};
use parking_lot::RwLock;

use crate::limited_display::LimitedDisplay;
use ext::{Chain, FileSpec, Holder};

pub const OVERRIDE_GOSSIP_CONFIG_FILENAME: &str = "override_gossip_config.json";

static PROGRAM: LazyLock<String> = LazyLock::new(|| {
    let Ok(path) = std::env::current_exe() else {
        return String::new();
    };
    path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned()
});

macro_rules! hl_warn {
    ($($t:tt)*) => {
        println!(
            "{} WARN >>> {} @@ {}\n",
            chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            PROGRAM.as_str(),
            LimitedDisplay(format_args!($($t)*))
        )
    };
}

#[inline(never)]
pub fn load_or_default(chain: Chain) -> Arc<RwLock<Holder>> {
    match ext::load_gossip_config(chain, None) {
        Ok(config) => config,
        Err(err) => {
            hl_warn!("using default gossip config: {err}");
            Arc::new(RwLock::new(Holder { version: 0, tracker: crate::file_tracker::new(FileSpec { path: OVERRIDE_GOSSIP_CONFIG_FILENAME.to_string(), required: false }, &chain) }))
        }
    }
}
