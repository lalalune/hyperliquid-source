//! Construction of a route, 0x3d4c7c0 to 0x57c6110.
use crate::db_hub::{Route, ShardDb, Table};
use base_liner::daily_liner::DailyLiner;
use db::db_hub::DbHub;
use node115_db::db_hub::DbKind;
use std::collections::BTreeMap;

#[inline(never)]
pub fn route<H, const N: usize>(kind: DbKind, hub: &DbHub<H>) -> Route<N> {
    let shard = crate::kinds::shard(kind);
    crate::kinds::force_build_mode();
    Route {
        pending: if kind.is_core_l1_tier() {
            Some(BTreeMap::new())
        } else {
            None
        },
        table: Table {
            prefix: crate::kinds::prefix(kind),
            db: hub.shard_db(shard).clone(),
            kind,
        },
        writer: if crate::kinds::writers_disabled() || !kind.has_dhs_writer() {
            None
        } else {
            Some(DailyLiner::open(&format!("dhs/{kind:?}")).into_hourly())
        },
    }
}
