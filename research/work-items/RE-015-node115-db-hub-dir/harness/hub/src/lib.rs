#![forbid(unsafe_code)]
//! Clean-room node #115 reconstruction of FDE 0x57c4420..0x57c461c (508 B), component storage (inferred):
//! the db_hub directory (the root override, else cham_dir + /hyperliquid_data/db_hub) and a two-entry map opened under it.
//! DbKind/Db/open_db are stand-ins: only the map key width (u8 enum, two variants) and the 8-byte value are recovered.
//! BTreeMap::from_iter stays out of line (node 0x5168300) without any annotation, as long as STATIC_CONFIG lives in another crate.

use gc::STATIC_CONFIG;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DbKind { A, B }
pub struct Db { pub kind: DbKind, pub dir: String }
#[inline(never)]
pub fn open_db(dir: &str, kind: DbKind) -> Arc<Db> { Arc::new(Db { kind, dir: dir.to_owned() }) }

pub struct DbHubConfig { pub root: Option<String> }
impl fmt::Display for DbHubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.root {
            Some(r) => write!(f, "{}", r),
            None => write!(f, "{}/hyperliquid_data/db_hub", STATIC_CONFIG.cham_dir),
        }
    }
}
pub struct DbHub { pub config: DbHubConfig, pub dbs: BTreeMap<DbKind, Arc<Db>> }
#[inline(never)]
pub fn new_hub(config: DbHubConfig) -> DbHub {
    let dir = config.to_string();
    let dbs = [DbKind::A, DbKind::B].into_iter().map(|k| (k, open_db(&dir, k))).collect();
    DbHub { config, dbs }
}
