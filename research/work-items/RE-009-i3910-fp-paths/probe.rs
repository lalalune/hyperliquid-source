//! Static inputs for the #115 Storage descriptor comparison. No entry point.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::{future::Future, panic::Location, pin::Pin};
use revm_bytecode::{Bytecode, primitives::U256};

mod base {
    pub mod src {
        use tokio::task::JoinError;
        pub mod fu;
        pub mod lu;
    }
}

pub fn join(task: fn() -> u64, label: &str) -> Pin<Box<dyn Future<Output = anyhow::Result<u64>> + '_>> {
    Box::pin(base::src::lu::background(task, label))
}

pub fn marker(
    directory: &String,
    ensure: fn(&str, &'static Location<'static>) -> anyhow::Result<()>,
) {
    base::src::fu::mark_tar_complete(directory, ensure)
}

pub fn quantity(value: &U256) -> serde_json::Result<String> {
    serde_json::to_string(value)
}

pub fn original(code: &Bytecode) -> &[u8] {
    code.original_byte_slice()
}

pub static HEIGHT_FILE: &str = node115_db::db_home::COPY_HEIGHT_FILE;

// The marker constrains the end of the restore identifier. It is excluded from registration.
pub static MARKER_FILE: &str = base::src::fu::TAR_COMPLETE;
