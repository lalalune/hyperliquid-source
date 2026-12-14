//! Owned shard groups in node #115. See RE-009-node115-native-hub-fold.
use super::{Databases, OwnedHome};
use node115_db::rocks_db::RocksDbShard::{EvmState, Exchange, Rpc};
use std::{fs, io, path::Path, sync::Arc};

/// Handles for the rendered path of a single shard group.
/// The caller selects a private offline root before registration.
pub struct NativeHub {
    pub home: String,
    pub dbs: Databases,
}

#[inline]
fn ensure_parent(path: &str) -> io::Result<()> {
    let parent = Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .unwrap_or(path);
    if !Path::new(parent).exists() || !fs::metadata(parent).is_ok_and(|m| m.is_dir()) {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

impl<const EVM: bool> OwnedHome<EVM> {
    /// Consume the registered home. A surviving handle keeps its own
    /// directory lease after the last hub reference goes away.
    #[inline(never)]
    pub fn into_hub(self, gib: Option<usize>) -> Arc<NativeHub> {
        node115_db::owned_db_home::OwnedDbDir::initialize_build_mode();
        let path = self.home.to_string();
        ensure_parent(&path).unwrap();
        let open = |shard| (shard, Arc::new(self.open(shard, gib)));
        let dbs = if EVM {
            // 0x37befde reads a single byte with 3 as the end marker.
            std::iter::once(EvmState).map(open).collect()
        } else {
            // 0x4e33feb stores a range 0..2 and two adjacent tags.
            [Exchange, Rpc].into_iter().map(open).collect()
        };
        Arc::new(NativeHub {
            home: self.home.clone(),
            dbs,
        })
    }
}
