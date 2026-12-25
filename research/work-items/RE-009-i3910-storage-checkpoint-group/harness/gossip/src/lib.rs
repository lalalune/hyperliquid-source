//! A crate with one caller of the scan, which is therefore inlined.
use db::db_home::{find_height, DbHome};

pub fn checkpoint(home: &DbHome, height: u64) -> Option<(String, u64)> {
    find_height(home, height)
}
