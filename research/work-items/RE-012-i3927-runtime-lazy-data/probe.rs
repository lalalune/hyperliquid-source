//! RE-012 #3927. Object-only layout witnesses for node #115.
use std::{net::Ipv4Addr, sync::LazyLock};

type Translations = Vec<(Ipv4Addr, Ipv4Addr)>;

#[repr(C)]
pub struct Settings {
    names: [String; 12],
    rest: [u64; 2],
    binaries_url: Option<String>,
    tail: [u64; 15],
}

const _: () = assert!(std::mem::size_of::<Settings>() == 448);
const _: () = assert!(std::mem::offset_of!(Settings, binaries_url) == 0x130);

unsafe extern "Rust" {
    safe fn read_settings() -> Settings;
    safe fn translation_pairs() -> Translations;
}

#[no_mangle]
pub static SETTINGS: LazyLock<Settings> = LazyLock::new(read_settings);

#[no_mangle]
pub static PRIVATE_TO_PUBLIC: LazyLock<Translations> = LazyLock::new(translation_pairs);

#[no_mangle]
pub fn translations() -> &'static Translations {
    LazyLock::force(&PRIVATE_TO_PUBLIC)
}

#[no_mangle]
pub static CACHE: &str = "node_artifact_2";
#[no_mangle]
pub static DIRECTORY: &str = "node-artifact-2";
#[no_mangle]
pub static CONFIGURATION_ERROR: &str = "CONFIGURATION ERROR";
#[no_mangle]
pub static METADATA: &str = "node_metadata";
#[no_mangle]
pub static REPLICA_CMDS: &str = "replica_cmds";
#[no_mangle]
pub static INDEXED_FIELDS: [&str; 2] = ["hyperliquid_index", "c"];
