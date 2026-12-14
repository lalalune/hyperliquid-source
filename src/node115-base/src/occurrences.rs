//! Shared per-source diagnostic counters. Node #115 0x1563d10.

use crate::lock_id::CodeLocation;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Instant;

type Table = HashMap<CodeLocation, (Instant, u64)>;
static COUNTERS: LazyLock<Mutex<Table>> = LazyLock::new(|| Mutex::new(Table::default()));

fn counters() -> MutexGuard<'static, Table> {
    COUNTERS.lock().unwrap_or_else(|error| error.into_inner())
}

include!("occurrences/count.rs");
