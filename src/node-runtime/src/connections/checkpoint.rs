//! EVM snapshot receipt at 0x2ad8f6a..0x2ad9d9c and its out-of-line paths.
use std::fmt;

use bincode_fork::ByteVec;
use net_utils::FramedTcpStream;

use super::evm_kvs::receive_pages;
use crate::NodeError;

/// Storage operations issued by the startup receiver. The caller supplies
/// a local checkpoint home and controls all filesystem effects. The database
/// handle must close on drop, before error cleanup can remove the directory.
pub trait EvmCheckpointStore {
    type Database;

    fn is_dir(&mut self, path: &str) -> bool;
    fn remove_dir(&mut self, path: &str) -> Result<(), String>;
    fn open_evm(&mut self, path: &str) -> Result<Self::Database, String>;
    fn submit(
        &mut self,
        db: &mut Self::Database,
        batch: Vec<(ByteVec, ByteVec)>,
    ) -> Result<(), String>;
    fn compact_all(&mut self, db: &mut Self::Database);
    fn is_file(&mut self, path: &str) -> bool;
    /// Include parent directory preparation in this operation.
    fn write_empty_marker(&mut self, path: &str) -> Result<(), String>;
}

/// Owned local directory passed to the two checkpoint path formatters.
pub struct EvmCheckpointHome(pub String);

impl fmt::Display for EvmCheckpointHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

impl EvmCheckpointHome {
    fn checkpoint_base(&self) -> String {
        format!("{self}/checkpoint")
    }

    /// 0x25d3e50 and 0x1692ab0 preserve separators and format height as u64.
    #[inline(never)]
    pub fn directory(&self, height: u64) -> String {
        format!("{}/{height}", self.checkpoint_base())
    }

    /// Consume pages from the current connection through Done. A successful
    /// return is the received charge. Publication of the marker is best effort.
    pub fn receive(
        &self,
        height: u64,
        stream: &mut FramedTcpStream,
        store: &mut impl EvmCheckpointStore,
    ) -> Result<u64, NodeError> {
        self.receive_from(
            height,
            |limit| stream.recv_limited_bincode(limit).map_err(|e| e.to_string()),
            store,
        )
    }

    // INFERRED #115 RE-012-peer-ingress. Expose the unchanged receiver to
    // the CLI for per-frame deadlines and a smaller local storage budget.
    pub fn receive_from(
        &self,
        height: u64,
        read: impl FnMut(u64) -> Result<net_utils::EvmKvsMsg, String>,
        store: &mut impl EvmCheckpointStore,
    ) -> Result<u64, NodeError> {
        let directory = self.directory(height);
        // The warning at 0x2ad9092 separates two distinct directory checks.
        if store.is_dir(&directory) && store.is_dir(&directory) {
            let _ = store.remove_dir(&directory);
        }

        let result = store
            .open_evm(&format!("{directory}/EvmState"))
            .map_err(NodeError::EvmKvsRead)
            .and_then(|mut db| {
                let total = receive_pages(read, |batch| store.submit(&mut db, batch))?;
                // 0x2ad965e passes two null ranges and ignores the status.
                store.compact_all(&mut db);
                let marker = format!("{directory}/CHECKPOINT_COMPLETE_EVMSTATE");
                if !store.is_file(&marker) {
                    let _ = store.write_empty_marker(&marker);
                }
                Ok(total)
            });
        // A failed open joins the same path as a read or submission error.
        if result.is_err() && store.is_dir(&directory) {
            let _ = store.remove_dir(&directory);
        }
        result
    }
}
