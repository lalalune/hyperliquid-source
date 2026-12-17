#![forbid(unsafe_code)]
include!("../RE-009-node115-current-evm-snapshot/probe.rs");

use node115_db::db_home::CheckpointCandidate;
impl Current {
    #[inline(never)]
    pub fn load(hub: Arc<NativeHub>, row: &CheckpointCandidate) -> Self {
        let bytes = fs::read(row.path.join("lt_hashes.json"));
        let db = &hub.dbs[&EvmState];
        let (hashes, _) = cache::load_or_rebuild(
            bytes.as_deref().map_err(|e| std::io::Error::from(e.kind())),
            || {
                node115_checkpoint_hash::rebuild(|prefix| {
                    db.iterator(rocksdb::IteratorMode::From(
                        prefix,
                        rocksdb::Direction::Forward,
                    ))
                })
            },
            |b| fs::write(row.path.join("lt_hashes.json"), b),
        )
        .unwrap();
        Self::new(hub, hashes)
    }

    pub fn check_routes(&self) {
        for hashed in [&self.accounts, &self.contracts, &self.storage] {
            let table = &hashed.route.table;
            assert_eq!(table.prefix, table.kind.prefix_bytes());
            assert!(Arc::ptr_eq(&table.db, &self.hub.dbs[&EvmState]));
        }
    }
}
